#include "patch_compat_filldir.h"
#include <vector>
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

PatchCompatFilldir::PatchCompatFilldir(const PatchBase& patch_base, uint64_t compat_filldir) : PatchBase(patch_base), m_compat_filldir(compat_filldir) {}

PatchCompatFilldir::~PatchCompatFilldir() {}

KModErr PatchCompatFilldir::patch_compat_filldir(const std::set<std::string>& names, const std::set<uint64_t>& ino_set) {
	GpX x1_name = x1;
	GpW w2_namelen = w2;
	GpX x4_ino = x4;

	std::vector<std::string> hide_names(names.begin(), names.end());
	std::vector<uint64_t> hide_inos(ino_set.begin(), ino_set.end());

	// 生成Hook func汇编命令
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_allow_visible = a->newLabel();

	// 这里下面是内核态要运行的指令
	kernel_module::arm64_before_hook_start(a);
	// 占满 x0~x9，临时寄存器从 x10 开始分配。
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpX xTask = pool.acquireX(); // x10
	GpX xTmp = pool.acquireX();  // x11

	// 比较进程名，放行白名单进程名。
	emit_check_current_allow_visible(a, L_allow_visible);

	// 按目录名称隐藏
	for (size_t i = 0; i < hide_names.size(); ++i) {
		Label L_next = a->newLabel();

		const auto& dir_name = hide_names[i];
		aarch64_asm_mov_w(a, w(xTask.id()), dir_name.length());
		a->cmp(w2_namelen, w(xTask.id()));
		a->b(CondCode::kNE, L_next); //下一个

		// memcmp key
		aarch64_asm_set_x_cstr_ptr(a, xTmp, dir_name);
		{
			RegProtectGuard g1(a, x0);
			kernel_module::string_ops::kmemcmp(a, x1_name, xTmp, xTask);
			a->mov(xTask, x0);
		}
		a->cbnz(xTask, L_next); //不相等，下一个

		// 隐藏文件夹的返回
		if (kernel_module::is_kernel_version_less("6.1.0")) {
			a->mov(x0, xzr);
		} else {
			a->mov(x0, Imm(1));
		}
		kernel_module::arm64_before_hook_end(a, false); // 直接返回，不跳回原函数

		a->bind(L_next);
	}

	// 按完整路径隐藏
	for (size_t i = 0; i < hide_inos.size(); ++i) {
		Label L_next = a->newLabel();
		aarch64_asm_mov_x(a, xTask, hide_inos[i]);
		a->cmp(x4_ino, xTask);
		a->b(CondCode::kNE, L_next); //下一个

		// 隐藏文件夹的返回
		if (kernel_module::is_kernel_version_less("6.1.0")) {
			a->mov(x0, xzr);
		} else {
			a->mov(x0, Imm(1));
		}
		kernel_module::arm64_before_hook_end(a, false); // 直接返回，不跳回原函数
		a->bind(L_next);
	}

	a->bind(L_allow_visible);
	kernel_module::arm64_before_hook_end(a, true); // 正常返回
	return patch_kernel_before_hook(m_compat_filldir, a);
}