#include "patch_avc_denied.h"
#include "patch_slow_avc_audit.h"
#include "process_utils.h"
#include "skroot_mem_guard.h"
#include "kernel_module_kit_umbrella.h"

#include <cstdio>

static KModErr get_surfaceflinger_sid(uint32_t &result_sid) {
    uint64_t result_sid_buf_kaddr = 0;
    RETURN_IF_ERROR(kernel_module::alloc_kernel_mem(4, result_sid_buf_kaddr));
    skroot_mem_guard result_sid_buf_guard(result_sid_buf_kaddr);

    uint64_t result = 0;
    RETURN_IF_ERROR(kernel_module::run_kernel_shellcode_result_u64([result_sid_buf_kaddr](Assembler* a, GpX& out_result_reg) -> bool {
        static const char ctx[] = "u:r:surfaceflinger:s0";
        aarch64_asm_set_x_cstr_ptr(a, x0, ctx);

        KModErr err = KModErr::ERR_MODULE_ASM;
        kernel_module::export_symbol::security_secctx_to_secid(a, err, x0, strlen(ctx), result_sid_buf_kaddr);
        RETURN_FALSE_IF_ERROR(err);
        out_result_reg = x0;
        return true;
    }, result));
    result_sid = 0;
    RETURN_IF_ERROR(kernel_module::read_kernel_mem(result_sid_buf_kaddr, &result_sid, sizeof(result_sid)));
    printf("u:r:surfaceflinger:s0 sid=%d\n", result_sid);
    return KModErr::OK;
}

static KModErr patch_kernel_handler(uint32_t allow_uid, uint32_t allow_sid) {
    uint32_t cred_offset = 0;
    RETURN_IF_ERROR(kernel_module::get_task_struct_cred_offset(cred_offset));
    printf("cred offset: 0x%x\n", cred_offset);

    uint32_t euid_offset = 0;
    RETURN_IF_ERROR(kernel_module::get_cred_euid_offset(euid_offset));
    printf("euid offset: 0x%x\n", euid_offset);

    uint64_t avc_denied_entry = 0;
	uint64_t avc_denied_ret = 0;
    uint32_t avc_denied_first_arg_size = 0;
    RETURN_IF_ERROR(kernel_module::get_avc_denied_kaddr(avc_denied_entry, avc_denied_ret, avc_denied_first_arg_size));
    printf("avc_denied addr:%llx, ret addr:%llx, first arg sz:%u\n", (unsigned long long)avc_denied_entry, (unsigned long long)avc_denied_ret, avc_denied_first_arg_size);

	uint64_t slow_avc_audit_addr = 0;
	RETURN_IF_ERROR(kernel_module::kallsyms_lookup_name("slow_avc_audit", slow_avc_audit_addr));
	printf("slow_avc_audit addr: %p\n", (void*)slow_avc_audit_addr);

	PatchBase patchBase(cred_offset, euid_offset, avc_denied_first_arg_size, allow_uid, allow_sid);
	PatchAvcDenied patch_avc_denied(patchBase, avc_denied_ret);
	PatchSlowAvcAudit patch_slow_avc_audit(patchBase, slow_avc_audit_addr);

	RETURN_IF_ERROR(patch_avc_denied.patch_avc_denied());
	RETURN_IF_ERROR(patch_slow_avc_audit.patch_slow_avc_audit());
    printf("patch_kernel_handler ret: OK\n");
	return KModErr::OK;
}

int skroot_module_main(const char* root_key, const char* module_private_dir) {
	
	uint32_t surfaceflinger_sid = 0;
	KModErr err = get_surfaceflinger_sid(surfaceflinger_sid);
	if (is_failed(err)) {
		printf("get_surfaceflinger_sid failed: %s\n", to_string(err).c_str());
		return -1;
	}
	uid_t surfaceflinger_uid = 0;
	if (!process_utils::get_process_uid("surfaceflinger", &surfaceflinger_uid)) {
		printf("surfaceflinger not found\n");
		return -1;
	}
	printf("surfaceflinger uid=%u\n", (unsigned int)surfaceflinger_uid);
	err = patch_kernel_handler(surfaceflinger_uid, surfaceflinger_sid);
	if (is_failed(err)) {
		printf("patch_kernel_handler failed: %s\n", to_string(err).c_str());
		return -1;
	}
	return 0;
}

// SKRoot 模块名片
// 字段说明见 module_descriptor.h
SKROOT_MODULE_NAME("SurfaceFlinger策略扩展模块")
SKROOT_MODULE_VERSION("1.0.1")
SKROOT_MODULE_DESC("内核层扩展SurfaceFlinger的SELinux策略权限，兼容特殊图层渲染场景，无侧信道痕迹。")
SKROOT_MODULE_AUTHOR("SKRoot")
SKROOT_MODULE_ID32("NnjbckdrunsCT4qwKLe5DDeYJwsRPV9B")
