#include "patch_avc_denied.h"

PatchAvcDenied::PatchAvcDenied(const PatchBase& patch_base, uint64_t avc_denied_ret)
	: PatchBase(patch_base), m_avc_denied_ret(avc_denied_ret) {}

PatchAvcDenied::~PatchAvcDenied() {}

/*
* avc_denied有两种形态，这里用了一个超级技巧，当走到return -EACCES;分支的时候，ssid和tsid的寄存器编号，一定是没被破坏的、还在的（是w0或w1或w2），因为编译器要走后面的avc_update_node，所以可以在return -EACCES;时继续用。
static noinline int avc_denied(struct selinux_state *state,
				   u32 ssid, u32 tsid,
				   u16 tclass, u32 requested,
				   u8 driver, u8 xperm, unsigned int flags,
				   struct av_decision *avd) {
	if (flags & AVC_STRICT)
		return -EACCES;

	if (enforcing_enabled(state) &&
		!(avd->flags & AVD_FLAGS_PERMISSIVE))
		return -EACCES;

	avc_update_node(state->avc, AVC_CALLBACK_GRANT, requested, driver,
			xperm, ssid, tsid, tclass, avd->seqno, NULL, flags);
	return 0;
}

static noinline int avc_denied(u32 ssid, u32 tsid,
				   u16 tclass, u32 requested,
				   u8 driver, u8 xperm, unsigned int flags,
				   struct av_decision *avd) {
	if (flags & AVC_STRICT)
		return -EACCES;

	if (enforcing_enabled() &&
		!(avd->flags & AVD_FLAGS_PERMISSIVE))
		return -EACCES;

	avc_update_node(AVC_CALLBACK_GRANT, requested, driver,
			xperm, ssid, tsid, tclass, avd->seqno, NULL, flags);
	return 0;
}
*/
KModErr PatchAvcDenied::patch_avc_denied() {
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label label_end = a->newLabel();
	kernel_module::arm64_before_hook_start(a);
	a->cbz(w0, label_end); // 已放行的继续走
	emit_check_current_allow_selinux_to_x10(a);
	a->cbz(x10, label_end);
	//放行SELinux
	a->mov(w0, wzr);
	a->bind(label_end);
	kernel_module::arm64_before_hook_end(a, true); // skroot特殊处理，avc_denied必须按正常继续走
	return patch_kernel_before_hook(m_avc_denied_ret, a);
}
