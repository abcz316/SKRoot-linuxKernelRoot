#include "patch_iterate_dir.h"
#include <vector>
using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;
namespace {
	struct dir_context {
		uint64_t actor;
		uint64_t pos;
	};
}


PatchIterateDir::PatchIterateDir(const PatchBase& patch_base, uint64_t iterate_dir) : PatchBase(patch_base), m_iterate_dir(iterate_dir) {}

PatchIterateDir::~PatchIterateDir() {}

KModErr PatchIterateDir::patch_iterate_dir(uint64_t original_filldir64, uint64_t target_filldir64) {
	GpX x1_ctx = x1;

	//生成Hook func汇编命令
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_continue_original = a->newLabel();
	kernel_module::arm64_before_hook_start(a);
	// 占满 x0~x9，临时寄存器从 x10 开始分配。
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpX xActor = pool.acquireX(); // x10
	GpX xTmp = pool.acquireX();   // x11

	a->cbz(x1_ctx, L_continue_original);

	a->ldr(xActor, ptr(x1_ctx, offsetof(dir_context, actor)));
	aarch64_asm_mov_x(a, xTmp, original_filldir64);
	a->cmp(xActor, xTmp);
	a->b(CondCode::kNE, L_continue_original);

	aarch64_asm_mov_x(a, xTmp, target_filldir64);
	a->str(xTmp, ptr(x1_ctx, offsetof(dir_context, actor)));

	a->bind(L_continue_original);
	kernel_module::arm64_before_hook_end(a, true);
	return patch_kernel_before_hook(m_iterate_dir, a);
}