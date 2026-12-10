#pragma once
#include <iostream>
#include <string>
#include "patch_base.h"

class PatchSelWriteLoad : public PatchBase {
public:
	PatchSelWriteLoad(const PatchBase& patch_base, uint64_t sel_write_load);
	~PatchSelWriteLoad();
	KModErr patch_sel_write_load(uint64_t record_kaddr, uint64_t control_kaddr);
private:
	uint64_t m_sel_write_load = 0;
};
