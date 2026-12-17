#include "patch_thermal_zone_get_temp.h"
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

PatchThermalZoneGetTemp::PatchThermalZoneGetTemp(const PatchBase& patch_base, uint64_t thermal_zone_get_temp) : PatchBase(patch_base), m_thermal_zone_get_temp(thermal_zone_get_temp) {}

PatchThermalZoneGetTemp::~PatchThermalZoneGetTemp() {}

KModErr PatchThermalZoneGetTemp::patch_thermal_zone_get_temp() {
	KModErr err = KModErr::OK;
	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_end = a->newLabel();
	kernel_module::arm64_before_hook_start(a);
	// 占满 x0~x9，临时寄存器从 x10 开始分配。
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpX xRealTemp = pool.acquireX(); // x10
	GpX xTmp = pool.acquireX();      // x11
	GpX xFakeTemp = pool.acquireX(); // x12
	GpW wRealTemp = w(xRealTemp.id());
	GpW wTmp = w(xTmp.id());
	GpW wFakeTemp = w(xFakeTemp.id());

	{
		RegProtectGuard g1(a, x1);
		kernel_module::arm64_emit_call_original(a); // 手动调用一次内核原始获取温度函数。
	}
	a->cbnz(w0, L_end); // 返回值非0，代表不成功，则直接结束。

	a->ldr(wRealTemp, ptr(x1)); // 读取内核即将要输出的温度。

	aarch64_asm_mov_w(a, wTmp, 30000); // 低温区放行
	a->cmp(wRealTemp, wTmp);
	a->b(CondCode::kLE, L_end);

	aarch64_asm_mov_w(a, wTmp, 95000); // 熔断保护 (通用版底线 95度)
	a->cmp(wRealTemp, wTmp);
	a->b(CondCode::kGE, L_end);

	// 精细化系数 0.30 (30%)
	// 逻辑：(Real - 30) * 0.30 + 30
	// 效果：95度(真实) -> 59.1度(伪装)。
	// 这是一个巧妙的数值：平时奔放，极限时触发轻度温控保护主板。
	// int fake = 30000 + ((real - 30000) * 30 / 100);
	// kernel_module::export_symbol::printk(a, err, "[!!!] thermal_zone_get_temp real val: %d\n", wRealTemp);

	// (real - 30000)
	aarch64_asm_mov_w(a, wTmp, 30000);
	a->sub(wFakeTemp, wRealTemp, wTmp);

	// (real - 30000) * 30
	aarch64_asm_mov_w(a, wTmp, 30);
	a->mul(wFakeTemp, wFakeTemp, wTmp);

	// (real - 30000) * 30 / 100
	aarch64_asm_mov_w(a, wTmp, 100);
	a->sdiv(wFakeTemp, wFakeTemp, wTmp);

	// 30000 + ((real - 30000) * 30 / 100)
	aarch64_asm_mov_w(a, wTmp, 30000);
	a->add(wFakeTemp, wFakeTemp, wTmp);

	// kernel_module::export_symbol::printk(a, err, "[!!!] thermal_zone_get_temp fake val: %d\n", wFakeTemp);

	a->str(wFakeTemp, ptr(x1));

	a->bind(L_end);
	kernel_module::arm64_before_hook_end(a, false);
	return patch_kernel_before_hook(m_thermal_zone_get_temp, a);
}