#pragma once
#include <iostream>
#include <vector>
#include "kernel_module_kit_umbrella.h"

class PatchBase {
public:
	PatchBase(uint32_t cred_offset, uint32_t euid_offset, uint32_t avc_denied_first_arg_size, uint32_t allow_uid, uint32_t allow_sid);
	PatchBase(const PatchBase& other);
	~PatchBase();
protected:
	GpW get_ssid_arg_cpu_reg();
	void emit_check_current_allow_selinux_to_x10(asmjit::a64::Assembler* a);

	KModErr patch_kernel_before_hook(uint64_t kaddr, const asmjit::a64::Assembler* a);
	KModErr patch_kernel_after_hook(uint64_t kaddr, const asmjit::a64::Assembler* a);

	uint32_t m_task_struct_offset_cred = 0;
	uint32_t m_cred_euid_offset = 0;
	uint32_t m_avc_denied_first_arg_size = 0;
	uint32_t m_allow_uid = 0;
	uint32_t m_allow_sid = 0;
};
