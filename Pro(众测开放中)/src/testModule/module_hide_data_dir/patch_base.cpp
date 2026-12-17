#include "patch_base.h"
using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

PatchBase::PatchBase(uint32_t task_struct_offset_cred, uint32_t cred_euid_offset, uint32_t comm_offset, const std::string& whitelist_comm_name)
	: m_task_struct_offset_cred(task_struct_offset_cred),
	m_cred_euid_offset(cred_euid_offset),
	m_comm_offset(comm_offset),
	m_whitelist_comm_name(whitelist_comm_name) {}

PatchBase::PatchBase(const PatchBase& other)
	: m_task_struct_offset_cred(other.m_task_struct_offset_cred),
	m_cred_euid_offset(other.m_cred_euid_offset),
	m_comm_offset(other.m_comm_offset),
	m_whitelist_comm_name(other.m_whitelist_comm_name) {}

PatchBase::~PatchBase() {}

void PatchBase::emit_check_current_allow_visible(Assembler* a, Label label_allow) {
	uint64_t comm_name_arr[2] = {0};
	size_t copy_len = std::min(m_whitelist_comm_name.length(), (size_t)(MY_TASK_COMM_LEN - 1));
	memcpy(comm_name_arr, m_whitelist_comm_name.c_str(), copy_len);

	// 占满 x0~x9，临时寄存器从 x10 开始分配。
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpX x_task = pool.acquireX(); // x10
	GpX x_tmp = pool.acquireX();  // x11
	GpX x_cmp = pool.acquireX();  // x12

	Label label_not_allow = a->newLabel();

	kernel_module::export_symbol::get_current(a, x_task, label_not_allow);
	a->ldr(x_tmp, ptr(x_task, m_task_struct_offset_cred));
	a->ldr(w(x_tmp.id()), ptr(x_tmp, m_cred_euid_offset)); // 读euid就够了
	a->cbnz(w(x_tmp.id()), label_not_allow); // euid is not root

	// 比较下进程名，放行白名单进程名。
	aarch64_asm_mov_w(a, w(x_tmp.id()), m_comm_offset);
	a->add(x_task, x_task, x_tmp); // 指针往后推
	a->ldr(x_tmp, ptr(x_task, 0));
	aarch64_asm_mov_x(a, x_cmp, comm_name_arr[0]);
	a->cmp(x_tmp, x_cmp);
	a->b(CondCode::kNE, label_not_allow);

	a->ldr(x_tmp, ptr(x_task, 8));
	aarch64_asm_mov_x(a, x_cmp, comm_name_arr[1]);
	a->cmp(x_tmp, x_cmp);
	a->b(CondCode::kNE, label_not_allow);

	a->b(label_allow);
	a->bind(label_not_allow);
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