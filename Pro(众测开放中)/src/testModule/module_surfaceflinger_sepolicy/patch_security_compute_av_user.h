#pragma once
#include <cstdint>
#include <iostream>
#include <string>
#include "patch_base.h"

class PatchSecurityComputeAvUser : public PatchBase {
public:
	PatchSecurityComputeAvUser(const PatchBase& patch_base, uint64_t security_compute_av_user_addr);
	~PatchSecurityComputeAvUser();
	KModErr patch_security_compute_av_user(uint32_t first_arg_sz, uint32_t allow_sid);
private:
	static std::vector<uint32_t> build_allow_tgids();
	uint64_t m_security_compute_av_user = 0;
};
