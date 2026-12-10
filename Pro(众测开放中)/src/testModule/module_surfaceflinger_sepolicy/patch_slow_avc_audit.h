#pragma once
#include <iostream>
#include <string>
#include "patch_base.h"

class PatchSlowAvcAudit : public PatchBase {
public:
	PatchSlowAvcAudit(const PatchBase& patch_base, uint64_t slow_avc_audit);
	~PatchSlowAvcAudit();
	KModErr patch_slow_avc_audit();
private:
	uint64_t m_slow_avc_audit = 0;
};
