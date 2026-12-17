#pragma once
#include <iostream>
#include <vector>
#include "kernel_module_kit_umbrella.h"

class PatchBase {
public:
	PatchBase(uint32_t cred_offset, uint32_t euid_offset);
	PatchBase(const PatchBase& other);
	~PatchBase();
protected:
	void emit_get_euid(asmjit::a64::Assembler* a, asmjit::a64::GpX x_uid, asmjit::Label on_error = asmjit::Label());
	void emit_uid_to_appid(asmjit::a64::Assembler* a, asmjit::a64::GpW w_uid, asmjit::a64::GpW w_tmp1, asmjit::a64::GpW w_tmp2, asmjit::a64::GpW w_appid);
	void emit_match_current_appid(asmjit::a64::Assembler* a, asmjit::a64::GpX x_uid,
		asmjit::a64::GpW w_tmp1, asmjit::a64::GpW w_tmp2, asmjit::a64::GpW w_appid,
		uint32_t target_uid, asmjit::Label label_not_match);
	KModErr patch_kernel_before_hook(uint64_t kaddr, const asmjit::a64::Assembler* a);
	KModErr patch_kernel_after_hook(uint64_t kaddr, const asmjit::a64::Assembler* a);

private:
	uint32_t m_cred_offset = 0;
	uint32_t m_euid_offset = 0;
};
