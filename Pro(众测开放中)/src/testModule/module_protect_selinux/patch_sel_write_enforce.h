#pragma once
#include <iostream>
#include <string>
#include "patch_base.h"

class PatchSelWriteEnforce : public PatchBase {
public:
	PatchSelWriteEnforce(const PatchBase& patch_base, uint64_t sel_write_enforce);
	~PatchSelWriteEnforce();
	KModErr patch_sel_write_enforce(uint64_t record_kaddr, uint64_t control_kaddr);
private:
	uint64_t m_sel_write_enforce = 0;
};
