#include "patch_base.h"
using namespace asmjit;

PatchBase::PatchBase(uint32_t cred_offset, uint32_t euid_offset, uint32_t avc_denied_first_arg_size, uint32_t allow_uid, uint32_t allow_sid)
	: m_task_struct_offset_cred(cred_offset),
	m_cred_euid_offset(euid_offset),
	m_avc_denied_first_arg_size(avc_denied_first_arg_size),
	m_allow_uid(allow_uid),
	m_allow_sid(allow_sid) {}

PatchBase::PatchBase(const PatchBase& other)
	: m_task_struct_offset_cred(other.m_task_struct_offset_cred),
	m_cred_euid_offset(other.m_cred_euid_offset),
	m_avc_denied_first_arg_size(other.m_avc_denied_first_arg_size),
	m_allow_uid(other.m_allow_uid),
	m_allow_sid(other.m_allow_sid) {}

PatchBase::~PatchBase() {}

GpW PatchBase::get_ssid_arg_cpu_reg() {
	if (m_avc_denied_first_arg_size == 4) return w0;
	if (m_avc_denied_first_arg_size == 8) return w1;
	return w0;
}

void PatchBase::emit_check_current_allow_selinux_to_x10(asmjit::a64::Assembler* a) {
	GpW w_ssid_arg = get_ssid_arg_cpu_reg();

	//生成Hook func汇编命令
	Label label_end = a->newLabel();

	a->mov(x10, Imm(0));

	//取自身task
	kernel_module::export_symbol::get_current(a, x11, label_end);
	a->ldr(x11, ptr(x11, m_task_struct_offset_cred));

	//安全判断
	a->cbz(x11, label_end);
	a->ldr(w12, ptr(x11, m_cred_euid_offset)); // 读euid就够了

	aarch64_asm_mov_w(a, w13, m_allow_uid);
	a->cmp(w12, w13);
	a->b(CondCode::kNE, label_end);

	aarch64_asm_mov_w(a, w11, m_allow_sid);
	a->cmp(w_ssid_arg, w11);

	a->b(CondCode::kNE, label_end);
	//放行SELinux
	a->mov(x10, Imm(1));
	a->bind(label_end);
}

KModErr PatchBase::patch_kernel_before_hook(uint64_t kaddr, const Assembler* a) {
	std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
	RETURN_IF_ERROR(kernel_module::install_kernel_function_before_hook(kaddr, bytes));
	return KModErr::OK;
}

KModErr PatchBase::patch_kernel_after_hook(uint64_t kaddr, const Assembler* a) {
	std::vector<uint8_t> bytes = aarch64_asm_to_bytes(a);
	RETURN_IF_ERROR(kernel_module::install_kernel_function_after_hook(kaddr, bytes));
	return KModErr::OK;
}
