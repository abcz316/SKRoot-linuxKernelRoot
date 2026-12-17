#pragma once
#include <iostream>
#include <vector>
#include "kernel_module_kit_umbrella.h"

class PatchBase {
public:
	PatchBase(uint32_t tgid_offset, uint32_t cred_offset, uint32_t avc_denied_first_arg_size);
	PatchBase(const PatchBase& other);
	~PatchBase();
protected:
	GpW get_ssid_arg_cpu_reg();
	KModErr emit_check_is_tgid(asmjit::a64::Assembler* a, const std::vector<uint32_t>& tgid_vec, asmjit::Label hit_label);

	KModErr patch_kernel_before_hook(uint64_t kaddr, const asmjit::a64::Assembler* a);
	KModErr patch_kernel_after_hook(uint64_t kaddr, const asmjit::a64::Assembler* a);

	uint32_t m_task_struct_offset_tgid = 0;
	uint32_t m_task_struct_offset_cred = 0;
	uint32_t m_avc_denied_first_arg_size = 0;
};
