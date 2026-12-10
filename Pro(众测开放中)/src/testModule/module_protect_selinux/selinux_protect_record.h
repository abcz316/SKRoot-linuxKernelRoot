#pragma once
#include <cstdint>
#include <cstddef>

struct SelinuxProtectRecord {
	uint32_t enforce_count;
	uint32_t policy_count;
};
static_assert(sizeof(SelinuxProtectRecord) == 8, "SelinuxProtectRecord 布局不可随意调整");
