#pragma once

#include <cstdint>
#include <cstddef>

#include "kernel_module_kit_umbrella.h"

struct skroot_mem_guard {
	uint64_t vaddr = 0;
	size_t len = 0;

	skroot_mem_guard() = default;

	skroot_mem_guard(uint64_t p, size_t n = 0) {
		reset(p, n);
	}

	skroot_mem_guard(const skroot_mem_guard&) = delete;
	skroot_mem_guard& operator=(const skroot_mem_guard&) = delete;

	skroot_mem_guard(skroot_mem_guard&& o) noexcept
		: vaddr(o.vaddr), len(o.len) {
		o.vaddr = 0;
		o.len = 0;
	}

	skroot_mem_guard& operator=(skroot_mem_guard&& o) noexcept {
		if (this != &o) {
			reset();

			vaddr = o.vaddr;
			len = o.len;

			o.vaddr = 0;
			o.len = 0;
		}
		return *this;
	}

	~skroot_mem_guard() {
		reset();
	}

	bool valid() const {
		return vaddr != 0;
	}

	explicit operator bool() const {
		return valid();
	}

	uint64_t get() const {
		return vaddr;
	}

	size_t size() const {
		return len;
	}

	static KModErr kernel_vfree(uint64_t addr) {
		if (addr == 0) return KModErr::OK;
		return kernel_module::free_kernel_mem(addr);
	}

	void reset(uint64_t p = 0, size_t n = 0) {
		if (valid()) {
			uint64_t old = vaddr;

			// 先清空，避免重复释放
			vaddr = 0;
			len = 0;

			(void)kernel_vfree(old);
		}

		if (p != 0) {
			vaddr = p;
			len = n;
		}
	}

	uint64_t release() {
		uint64_t p = vaddr;
		vaddr = 0;
		len = 0;
		return p;
	}
};
