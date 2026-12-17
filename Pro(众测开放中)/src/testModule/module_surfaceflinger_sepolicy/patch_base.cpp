#include "patch_base.h"
using namespace asmjit;

PatchBase::PatchBase(uint32_t tgid_offset, uint32_t cred_offset, uint32_t avc_denied_first_arg_size)
	: m_task_struct_offset_tgid(tgid_offset),
	m_task_struct_offset_cred(cred_offset),
	m_avc_denied_first_arg_size(avc_denied_first_arg_size) {}

PatchBase::PatchBase(const PatchBase& other)
	: m_task_struct_offset_tgid(other.m_task_struct_offset_tgid),
	m_task_struct_offset_cred(other.m_task_struct_offset_cred),
	m_avc_denied_first_arg_size(other.m_avc_denied_first_arg_size) {}

PatchBase::~PatchBase() {}

GpW PatchBase::get_ssid_arg_cpu_reg() {
	if (m_avc_denied_first_arg_size == 4) return w0;
	if (m_avc_denied_first_arg_size == 8) return w1;
	return w0;
}

KModErr PatchBase::emit_check_is_tgid(Assembler* a, const std::vector<uint32_t>& tgid_vec, Label hit_label) {
	// 构造以 0 结尾的 tgid 列表（0 作为结束标志）
	std::vector<uint32_t> tgid_list;
	tgid_list.reserve(tgid_vec.size() + 1);
	for (uint32_t tgid : tgid_vec) {
		if (tgid == 0) continue;
		tgid_list.push_back(tgid);
	}
	tgid_list.push_back(0);

	const size_t min_alloc_size = 100 * sizeof(tgid_list[0]);
	const size_t tgid_vec_bytes = tgid_list.size() * sizeof(tgid_list[0]);
	const size_t alloc_size = tgid_vec_bytes < min_alloc_size ? min_alloc_size : tgid_vec_bytes;

	uint64_t tgid_vec_kaddr = 0;
	RETURN_IF_ERROR(kernel_module::alloc_kernel_mem(static_cast<uint32_t>(alloc_size), tgid_vec_kaddr));
	RETURN_IF_ERROR(kernel_module::fill00_kernel_mem(tgid_vec_kaddr, static_cast<uint32_t>(alloc_size)));
	RETURN_IF_ERROR(kernel_module::write_kernel_mem(tgid_vec_kaddr, tgid_list.data(), static_cast<uint32_t>(tgid_vec_bytes)));

	Label L_tgid_loop = a->newLabel();
	Label L_tgid_done = a->newLabel();

	// 占满 x0~x9，临时寄存器从 x10 开始分配。
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpX xTask = pool.acquireX();   // x10
	GpW wTgid = w(xTask.id());     // w10
	GpX xCursor = pool.acquireX(); // w11
	GpX xIdx = pool.acquireX();    // x12
	GpW wVal = pool.acquireW();    // w13

	//取自身task，读取tgid
	kernel_module::export_symbol::get_current(a, xTask, L_tgid_done);
	a->ldr(wTgid, ptr(xTask, m_task_struct_offset_tgid));

	//遍历tgid列表：匹配上直接跳到 hit_label，遇到0结束
	aarch64_asm_mov_x(a, xCursor, tgid_vec_kaddr);
	a->mov(xIdx, xzr); // for i = 0

	a->bind(L_tgid_loop);
	a->ldr(wVal, ptr(xCursor, xIdx)); // value = *(uint32_t*)(addr + i);
	a->cbz(wVal, L_tgid_done); // 遇到0，结束
	a->add(xIdx, xIdx, Imm(4));

	a->cmp(wTgid, wVal); // check is target tgid
	a->b(CondCode::kNE, L_tgid_loop); // check is target tgid

	a->b(hit_label);
	a->bind(L_tgid_done);
	return KModErr::OK;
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
