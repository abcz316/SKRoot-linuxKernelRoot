#include "patch_avc_denied.h"

PatchAvcDenied::PatchAvcDenied(const PatchBase& patch_base, uint64_t avc_denied_ret)
	: PatchBase(patch_base), m_avc_denied_ret(avc_denied_ret) {}

PatchAvcDenied::~PatchAvcDenied() {}

KModErr PatchAvcDenied::patch_avc_denied(const std::vector<uint32_t>& allow_tgid_vec) {
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_allow = a->newLabel();
	Label L_skip_override = a->newLabel();
	kernel_module::arm64_before_hook_start(a);

	a->cbz(w0, L_skip_override); // 已放行的继续走，不修改返回值
	RETURN_IF_ERROR(emit_check_is_tgid(a, allow_tgid_vec, L_allow));
	a->b(L_skip_override);
	//放行SELinux
	a->bind(L_allow);
	a->mov(w0, wzr);
	a->bind(L_skip_override);

	kernel_module::arm64_before_hook_end(a, true); // skroot特殊处理，avc_denied必须按正常继续走
	return patch_kernel_before_hook(m_avc_denied_ret, a);
}
