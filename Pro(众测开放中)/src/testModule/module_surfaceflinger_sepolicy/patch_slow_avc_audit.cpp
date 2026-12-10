#include "patch_slow_avc_audit.h"

PatchSlowAvcAudit::PatchSlowAvcAudit(const PatchBase& patch_base, uint64_t slow_avc_audit)
	: PatchBase(patch_base), m_slow_avc_audit(slow_avc_audit) {}

PatchSlowAvcAudit::~PatchSlowAvcAudit() {}

KModErr PatchSlowAvcAudit::patch_slow_avc_audit() {
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label label_end = a->newLabel();
	kernel_module::arm64_before_hook_start(a);

	emit_check_current_allow_selinux_to_x10(a);
	a->cbz(x10, label_end); // 未放行的进程：跳回原函数，正常审计
	kernel_module::arm64_before_hook_end(a, false); // 放行：直接返回，不再打印 avc denied

	a->bind(label_end);
	kernel_module::arm64_before_hook_end(a, true);
	return patch_kernel_before_hook(m_slow_avc_audit, a);
}
