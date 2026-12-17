#include "patch_security_compute_av_user.h"
#include <cstddef>
#include <cstdio>
#include "utils/process_utils.h"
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

struct av_decision {
	uint32_t allowed;
	uint32_t auditallow;
	uint32_t auditdeny;
	uint32_t seqno;
	uint32_t flags;
};

PatchSecurityComputeAvUser::PatchSecurityComputeAvUser(const PatchBase& patch_base, uint64_t security_compute_av_user_addr)
	: PatchBase(patch_base), m_security_compute_av_user(security_compute_av_user_addr) {}

PatchSecurityComputeAvUser::~PatchSecurityComputeAvUser() {}

std::vector<uint32_t> PatchSecurityComputeAvUser::build_allow_tgids() {
	constexpr uid_t kAidAppStart = 10000;
	static constexpr const char* kTargetProcessNames[] = {
		"surfaceflinger",
		"servicemanager",
		"hwservicemanager",
		"vndservicemanager",
	};

	std::vector<uint32_t> allow_tgid_vec;
	std::vector<pid_t> system_tgids = process_utils::find_all_tgids_by_uid_less_than_sorted(kAidAppStart);
	for (pid_t tgid : system_tgids) {
		bool matched = (tgid == 1);
		for (const char* process_name : kTargetProcessNames) {
			if (matched) break;
			matched = process_utils::is_target_process(tgid, process_name);
		}
		if (matched) {
			allow_tgid_vec.push_back(static_cast<uint32_t>(tgid));
		}
	}
	return allow_tgid_vec;
}

// 第一种形式：void security_compute_av_user(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd);
// 第二种形式：void security_compute_av_user(struct selinux_state *state, u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd);
KModErr PatchSecurityComputeAvUser::patch_security_compute_av_user(uint32_t first_arg_sz, uint32_t allow_sid) {
	GpW w_ssid_arg = first_arg_sz == 8 ? w1 : w0;
	GpX x_avd_arg = first_arg_sz == 8 ? x4 : x3;
	std::vector<uint32_t> allow_tgid_vec = build_allow_tgids();
	printf("selinux avc allow tgid:");
	for (size_t i = 0; i < allow_tgid_vec.size(); ++i) {
		if (i) printf(",");
		printf("%u", allow_tgid_vec[i]);
	}
	printf("\n");

	aarch64_asm_ctx asm_ctx = init_aarch64_asm();
	auto a = asm_ctx.assembler();
	Label L_allow = a->newLabel();
	Label L_continue_original = a->newLabel();

	// 占满 x0~x9，临时寄存器从 x10 开始分配
	IdleRegPool pool = IdleRegPool::make(x0, x1, x2, x3, x4, x5, x6, x7, x8, x9);
	GpW wTmp = pool.acquireW(); // w10

	kernel_module::arm64_before_hook_start(a);

	RETURN_IF_ERROR(emit_check_is_tgid(a, allow_tgid_vec, L_allow));
	a->b(L_continue_original);

	a->bind(L_allow);

	// ssid 必须是目标 allow_sid，否则走原函数
	aarch64_asm_mov_w(a, wTmp, allow_sid);
	a->cmp(w_ssid_arg, wTmp);
	a->b(CondCode::kNE, L_continue_original);

	// avd->allowed = 0xFFFFFFFF：命中放行的 ssid 后，直接给足全部权限
	aarch64_asm_mov_w(a, wTmp, 0xFFFFFFFFu);
	a->str(wTmp, ptr(x_avd_arg, offsetof(av_decision, allowed)));

	kernel_module::arm64_before_hook_end(a, false);

	a->bind(L_continue_original);
	kernel_module::arm64_before_hook_end(a, true);
	return patch_kernel_before_hook(m_security_compute_av_user, a);
}
