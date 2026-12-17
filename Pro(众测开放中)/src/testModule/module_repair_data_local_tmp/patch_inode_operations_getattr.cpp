#include "patch_inode_operations_getattr.h"
using namespace asmjit;
using namespace asmjit::a64;
using namespace asmjit::a64::Predicate;

/*
在 AArch64（ARM64）架构中, 根据 AAPCS64 调用约定：
    X0–X7：传递参数和返回值
    X8：系统调用号或临时
    X9–X15：调用者易失（caller‑saved）临时寄存器
    X16–X17（IP0/IP1）：过程内调用临时寄存器，用于短期跳转代码
    X18：平台保留寄存器（platform register），arm64内核启用SCS时，会x18作为shadow call stack指针
    X19–X28：被调用者保存寄存器（callee‑saved）
    X29（FP）：帧指针
    X30（LR）：链接寄存器
    SP：栈指针

在Hook内核函数中：
1.必须要保存、恢复的寄存器：x0–x7、X19–X28、X29-X30
2.能自由修改、无需额外保存／恢复的寄存器是：x9–x17
3.尽量避开使用的寄存器：x18

简而言之：X9到X17之间的寄存器可以随便用，其他寄存器需要先保存再用，用完需恢复。

ABI 规定哪些寄存器需要保存？
caller-saved（会被调用者破坏）：X0..X17、Q0..Q7
callee-saved（必须由被调函数保存）：X19..X29、Q8..Q15、SP、FP、LR
也就是说，像 get_task_mm 这种标准C函数，它自己保证不会破坏 callee-saved 寄存器。


在线Linux内核源码预览，快速定位寻找查询Linux函数声明、实现的网址：
 https://elixir.bootlin.com/linux
android版本的差异内核源码浏览：
 https://android.googlesource.com/kernel/common/
*/

PatchInodeOperationsGetattr::PatchInodeOperationsGetattr(const PatchBase& patch_base, uint64_t inode_operations_getattr) : PatchBase(patch_base), m_inode_operations_getattr(inode_operations_getattr) {}

PatchInodeOperationsGetattr::~PatchInodeOperationsGetattr() {}

KModErr PatchInodeOperationsGetattr::patch_inode_operations_getattr(uint32_t kstat_ino_offset, uint64_t old_ino, uint64_t new_ino) {
	GpX x_kstat;
	if(kernel_module::is_kernel_version_less("4.11.0")) {
		x_kstat = x2;
	} else if(kernel_module::is_kernel_version_less("5.12.0")) {
		x_kstat = x1;
	} else {
		x_kstat = x2;
	}

	// 生成Hook func汇编命令
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_finish = a->newLabel();
	// 这里下面是内核态要运行的指令
	kernel_module::arm64_before_hook_start(a);
	{
		RegProtectGuard r(a, x_kstat);
		kernel_module::arm64_emit_call_original(a);
	}
	a->cbnz(w0, L_finish);
	// 占满 x0~x9，临时寄存器从 x10 开始分配。
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpX xAddr = pool.acquireX(); // x10
	GpX xIno = pool.acquireX();  // x11
	GpX xCmp = pool.acquireX();  // x12

	aarch64_asm_mov_x(a, xAddr, (uint32_t)kstat_ino_offset);
	a->add(xAddr, x_kstat, xAddr);
	a->ldr(xIno, ptr(xAddr)); // current ino

	aarch64_asm_mov_x(a, xCmp, (uint32_t)old_ino);
	a->cmp(xIno, xCmp);
	a->b(CondCode::kNE, L_finish);
	aarch64_asm_mov_x(a, xCmp, new_ino);
	a->str(xCmp, ptr(xAddr));
	a->bind(L_finish);
	kernel_module::arm64_before_hook_end(a, false); // 已经执行过了，不再跳回原函数了
	return patch_kernel_before_hook(m_inode_operations_getattr, a);
}