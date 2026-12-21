#include "patch_avc_denied.h"
#include "patch_slow_avc_audit.h"
#include "patch_security_compute_av_user.h"
#include "kernel_module_kit_umbrella.h"
#include "utils/skroot_mem_guard.h"
#include "utils/process_utils.h"
#include "utils/find_kernel_func_arg_size_helper.h"

#include <cstdio>
#include <cstring>

static KModErr get_surfaceflinger_sid(uint32_t &result_sid) {
    uint64_t result_sid_buf_kaddr = 0;
    RETURN_IF_ERROR(kernel_module::alloc_kernel_mem(4, result_sid_buf_kaddr));
    skroot_mem_guard result_sid_buf_guard(result_sid_buf_kaddr);
    RETURN_IF_ERROR(kernel_module::fill00_kernel_mem(result_sid_buf_kaddr, 4));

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

static KModErr patch_kernel_handler(const std::vector<uint32_t>& allow_tgid_vec, uint32_t allow_sid) {
    uint32_t cred_offset = 0;
    RETURN_IF_ERROR(kernel_module::get_task_struct_cred_offset(cred_offset));
    printf("cred offset: 0x%x\n", cred_offset);

    uint32_t tgid_offset = 0;
    RETURN_IF_ERROR(kernel_module::get_task_struct_tgid_offset(tgid_offset));
    printf("tgid offset: 0x%x\n", tgid_offset);
	uint64_t avc_denied_ret = 0;
    uint32_t avc_denied_first_arg_size = 0;
    RETURN_IF_ERROR(kernel_module::get_avc_denied_kaddr(nullptr, &avc_denied_ret, &avc_denied_first_arg_size));
    printf("avc_denied ret addr:%llx, first arg sz:%u\n", (unsigned long long)avc_denied_ret, avc_denied_first_arg_size);

	uint64_t slow_avc_audit_addr = 0;
	RETURN_IF_ERROR(kernel_module::kallsyms_lookup_name("slow_avc_audit", slow_avc_audit_addr));
	printf("slow_avc_audit addr: %p\n", (void*)slow_avc_audit_addr);

	uint64_t security_compute_av_user_addr = 0;
	RETURN_IF_ERROR(kernel_module::kallsyms_lookup_name("security_compute_av_user", security_compute_av_user_addr));

	uint32_t security_compute_av_user_size = 0;
	kernel_module::get_symbol_size(security_compute_av_user_addr, security_compute_av_user_size);

	uint32_t security_compute_av_user_first_arg_sz = 0;
	RETURN_IF_ERROR(kernel_module::find_kernel_func_arg_size(security_compute_av_user_addr, security_compute_av_user_size, 0, security_compute_av_user_first_arg_sz));
	printf("security_compute_av_user addr:%llx, func sz:%u, first arg sz:%u\n", (unsigned long long)security_compute_av_user_addr, security_compute_av_user_size, security_compute_av_user_first_arg_sz);

	PatchBase patchBase(tgid_offset, cred_offset, avc_denied_first_arg_size);
	PatchAvcDenied patch_avc_denied(patchBase, avc_denied_ret);
	PatchSlowAvcAudit patch_slow_avc_audit(patchBase, slow_avc_audit_addr);
	PatchSecurityComputeAvUser patch_security_compute_av_user(patchBase, security_compute_av_user_addr);

	RETURN_IF_ERROR(patch_avc_denied.patch_avc_denied(allow_tgid_vec));
	RETURN_IF_ERROR(patch_slow_avc_audit.patch_slow_avc_audit(allow_tgid_vec));
	RETURN_IF_ERROR(patch_security_compute_av_user.patch_security_compute_av_user(security_compute_av_user_first_arg_sz, allow_sid));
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
	pid_t surfaceflinger_tgid = 0;
	if (!process_utils::get_process_tgid("surfaceflinger", &surfaceflinger_tgid)) {
		printf("surfaceflinger not found\n");
		return -1;
	}
	printf("surfaceflinger tgid=%d\n", (int)surfaceflinger_tgid);
	err = patch_kernel_handler({ static_cast<uint32_t>(surfaceflinger_tgid) }, surfaceflinger_sid);
	if (is_failed(err)) {
		printf("patch_kernel_handler failed: %s\n", to_string(err).c_str());
		return -1;
	}
	return 0;
}

// SKRoot 模块名片
// 字段说明见 module_descriptor.h
SKROOT_MODULE_NAME("SurfaceFlinger策略扩展模块")
SKROOT_MODULE_VERSION("1.0.3")
SKROOT_MODULE_DESC("内核层扩展SurfaceFlinger的SELinux策略权限，兼容特殊图层渲染场景，无侧信道痕迹。仅供学习写法使用，非必要不安装本模块")
SKROOT_MODULE_AUTHOR("SKRoot")
SKROOT_MODULE_ID32("NnjbckdrunsCT4qwKLe5DDeYJwsRPV9B")
