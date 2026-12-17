#pragma once
#include <iostream>
#include <string>
#include "patch_base.h"

class PatchAvcDenied : public PatchBase {
public:
	PatchAvcDenied(const PatchBase& patch_base, uint64_t avc_denied_ret);
	~PatchAvcDenied();
	KModErr patch_avc_denied(const std::vector<uint32_t>& allow_tgid_vec);
private:
	uint64_t m_avc_denied_ret = 0;
};
