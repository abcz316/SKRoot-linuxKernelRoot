#include "patch_slow_avc_audit.h"

PatchSlowAvcAudit::PatchSlowAvcAudit(const PatchBase& patch_base, uint64_t slow_avc_audit)
	: PatchBase(patch_base), m_slow_avc_audit(slow_avc_audit) {}

PatchSlowAvcAudit::~PatchSlowAvcAudit() {}

KModErr PatchSlowAvcAudit::patch_slow_avc_audit(const std::vector<uint32_t>& allow_tgid_vec) {
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_allow = a->newLabel();
	Label L_continue_original = a->newLabel();
	kernel_module::arm64_before_hook_start(a);

	RETURN_IF_ERROR(emit_check_is_tgid(a, allow_tgid_vec, L_allow));
	a->b(L_continue_original);
	a->bind(L_allow);
	kernel_module::arm64_before_hook_end(a, false); // 放行：直接返回，不再打印 avc denied
	a->bind(L_continue_original); // 未放行的进程：继续执行原函数，正常审计
	
	kernel_module::arm64_before_hook_end(a, true);
	return patch_kernel_before_hook(m_slow_avc_audit, a);
}
