#pragma once
#include <iostream>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <vector>
#include "kernel_module_kit_umbrella.h"
#include "aarch64_asm_arg.h"

/***************************************************************************
 * 内核导出符号（exported symbols）调用封装
 *
 * 功能：简化内核导出符号调用，统一入口。外部调用无需关心符号解析、寻址、传参序列等细节，让上层逻辑更专注于业务流程。
 *
 * 实现：细节位于 module_base_kernel_export_symbol.inl（可按需扩展更多符号封装）。
 *
 * 寄存器说明：
 *    X0 可作为入参寄存器使用；调用结束后 X0 存放返回值（因此会被改写/覆盖）；
 *    X1～X17、X29、X30 调用前后值保持不变（外部无需保护）；
 *    X18～X28 可能被内部用作临时寄存器并被改写；如需保持请由调用方自行保护。
 *
 * 错误处理：out_err 用于回传错误码（成功为 OK），接收寻址失败等错误信息；调用方可据此决定是否继续生成后续指令。
 * 
 * 用法示例：
 * {
 *   RegProtectGuard g1(a, x0);  // 保存 X0 原值，作用域结束恢复；避免被下方返回值覆盖
 *   aarch64_asm_mov_x(a, x1, 128);
 *   export_symbol::kmalloc(a, err, x1, KmallocFlags::GFP_KERNEL);
 *   RETURN_IF_ERROR(err);       // 若符号寻址/调用失败则中止生成
 *   a->mov(x10, x0);            // 将返回值转存到 X10，供作用域外使用
 * }
 * a->cbz(x10, L_equal);        // 通过 X10 判断返回值
 ***************************************************************************/
namespace kernel_module {
namespace export_symbol {
using namespace asmjit::a64;
// 原型：struct task_struct *current(void); 获取current指针并赋值到寄存器out_regs。注意：当kthread场景下会获取到current为空，同时会跳转到 on_error 标签（可选）。无返回值。
void get_current(Assembler* a, GpX out_regs, Label on_error = Label());

// 获取当前线程的 thread_info 指针并赋值到寄存器 out_regs。需判空，无返回值。
void get_current_thread_info(Assembler* a, GpX out_regs);

// 原型：unsigned long copy_from_user(void *to, const void __user *from, unsigned long n); 返回值为 X0 寄存器
void copy_from_user(Assembler* a, KModErr& out_err, GpX to, GpX __user_from, GpX n);
void copy_from_user(Assembler* a, KModErr& out_err, GpX to, GpX __user_from, uint64_t n);

// 原型：unsigned long copy_to_user(void __user *to, const void *from, unsigned long n); 返回值为 X0 寄存器
void copy_to_user(Assembler* a, KModErr& out_err, GpX __user_to, GpX from, GpX n);
void copy_to_user(Assembler* a, KModErr& out_err, GpX __user_to, GpX from, uint64_t n);

// 原型：long copy_from_kernel_nofault(void *dst, const void *src, size_t size); 返回值为 X0 寄存器
void copy_from_kernel_nofault(Assembler* a, KModErr& out_err, GpX dst, GpX src, GpX size);
void copy_from_kernel_nofault(Assembler* a, KModErr& out_err, GpX dst, GpX src, uint64_t size);

// 原型：void printk(const char *fmt, ...); 无返回值
template <typename... Regs>
void printk(Assembler* a, KModErr& out_err, const char *fmt, Regs... regs) {
    auto orig = mk_args(std::forward<Regs>(regs)...);
    void printk(Assembler* a, KModErr& out_err, const char *fmt, const Arm64Arg* regs, int regs_count);
    printk(a, out_err, fmt, orig.data(), static_cast<int>(orig.size()));
}

// 原型: unsigned long kallsyms_lookup_name(const char *name); 返回值为 X0 寄存器
void kallsyms_lookup_name(Assembler* a, KModErr& out_err, GpX name);

// 原型: int kallsyms_lookup_size_offset(unsigned long addr, unsigned long *symbolsize, unsigned long *offset) 返回值为 W0 寄存器
void kallsyms_lookup_size_offset(Assembler* a, KModErr& out_err, GpX addr, GpX symbolsize, GpX offset);
void kallsyms_lookup_size_offset(Assembler* a, KModErr& out_err, uint64_t addr, GpX symbolsize, GpX offset);

// 原型：struct module *find_module(const char *name); 返回值为 X0 寄存器
void find_module(Assembler* a, KModErr& out_err, GpX name);
// find_module (外部封装版本)：按模块名查找内核模块，结果写入 out_struct_module（未找到为 0），返回值为 OK 代表执行成功
KModErr find_module(const char* name, uint64_t& out_struct_module);

//TODO：有问题会死机待修复，请先使用kallsyms_lookup_name
// 原型：int fn(void *data, const char *name, struct module *mod, unsigned long addr)，设置末尾 X0 返回值非0代表终止遍历。
// typedef void (*SymbolCb)(
//     Assembler* a, // Assembler 对象，用于生成 ARM64 指令
//     GpX data,     // 用户数据寄存器，对应 void* data
//     GpX name_ptr, // 符号名指针寄存器，指向内核符号字符串
//     GpX mod,      // 符号所属模块(struct module*)寄存器，可能为 NULL
//     GpX addr      // 符号地址寄存器
// );
// // 原型: int kallsyms_on_each_symbol(int (*fn)(void * data, const char * name, struct module *mod, unsigned long addr), void *data); 返回值为 X0 寄存器
// void kallsyms_on_each_symbol(Assembler* a, KModErr& out_err, SymbolCb fn, GpX data);

// 原型: struct mm_struct *get_task_mm(struct task_struct *task); 返回值为 X0 寄存器
void get_task_mm(Assembler* a, KModErr& out_err, GpX task);

// 原型: void mmput(struct mm_struct *mm) 无返回值
void mmput(Assembler* a, KModErr& out_err, GpX mm);

// 原型：struct vm_area_struct *find_vma(struct mm_struct *mm, unsigned long addr); 返回值为 X0 寄存器
void find_vma(Assembler* a, KModErr& out_err, GpX mm, GpX addr);
void find_vma(Assembler* a, KModErr& out_err, GpX mm, uint64_t addr);
void find_vma(Assembler* a, KModErr& out_err, uint64_t mm, uint64_t addr);

// 原型：struct vm_struct *find_vm_area(const void *addr); 返回值为 X0 寄存器
void find_vm_area(Assembler* a, KModErr& out_err, GpX addr);
void find_vm_area(Assembler* a, KModErr& out_err, uint64_t addr);

// 原型: int set_memory_ro(unsigned long addr, int numpages); 返回值为 W0 寄存器
void set_memory_ro(Assembler* a, KModErr& out_err, GpX addr, GpW numpages);
void set_memory_ro(Assembler* a, KModErr& out_err, uint64_t addr, uint32_t numpages);

// 原型: int set_memory_rw(unsigned long addr, int numpages); 返回值为 W0 寄存器
void set_memory_rw(Assembler* a, KModErr& out_err, GpX addr, GpW numpages);
void set_memory_rw(Assembler* a, KModErr& out_err, uint64_t addr, uint32_t numpages);

// 原型: int set_memory_nx(unsigned long addr, int numpages); 返回值为 W0 寄存器
void set_memory_nx(Assembler* a, KModErr& out_err, GpX addr, GpW numpages);
void set_memory_nx(Assembler* a, KModErr& out_err, uint64_t addr, uint32_t numpages);

// 原型: int set_memory_x(unsigned long addr, int numpages); 返回值为 W0 寄存器
void set_memory_x(Assembler* a, KModErr& out_err, GpX addr, GpW numpages);
void set_memory_x(Assembler* a, KModErr& out_err, uint64_t addr, uint32_t numpages);

enum class KmallocFlags : uint32_t {
    GFP_KERNEL = 0,        // 默认的内存分配标志
    GFP_ATOMIC = 1,        // 不允许阻塞的内存分配
    GFP_HIGHUSER = 2,      // 高端用户内存
    GFP_DMA = 4,           // 支持 DMA 的内存
    GFP_USER = 8,          // 用户空间内存
    GFP_RECLAIMABLE = 16,  // 可回收的内存
    GFP_ZERO = 32          // 分配内存并清零
};
// 原型：void * kmalloc(size_t size, gfp_t flags); 返回值为 X0 寄存器
void kmalloc(Assembler* a, KModErr& out_err, GpX size, GpW flags);
void kmalloc(Assembler* a, KModErr& out_err, GpX size, KmallocFlags flags);
void kmalloc(Assembler* a, KModErr& out_err, uint64_t size, KmallocFlags flags);
// kmalloc (外部封装版本)：申请内核内存，结果写入 out_objp，返回值为 OK 代表执行成功
KModErr kmalloc(uint64_t size, KmallocFlags flags, uint64_t& out_objp);

// 原型：void kfree(const void *objp) 无返回值
void kfree(Assembler* a, KModErr& out_err, GpX objp);
// kfree (外部封装版本)：释放内核内存，返回值为 OK 代表执行成功
KModErr kfree(uint64_t objp);

namespace linux_above_6_12_0 {
enum class ExecmemTypes : uint32_t {
    EXECMEM_DEFAULT = 0,
	EXECMEM_MODULE_TEXT = EXECMEM_DEFAULT,
	EXECMEM_KPROBES,
	EXECMEM_FTRACE,
	EXECMEM_BPF,
	EXECMEM_MODULE_DATA,
	EXECMEM_TYPE_MAX,
};
// 原型：void *execmem_alloc(enum execmem_type type, size_t size); 返回值为 X0 寄存器
void execmem_alloc(Assembler* a, KModErr& out_err, GpW type, GpX size);
void execmem_alloc(Assembler* a, KModErr& out_err, ExecmemTypes type, uint64_t size);
// execmem_alloc (外部封装版本)：申请内核内存，结果写入 out_ptr，返回值为 OK 代表执行成功
KModErr execmem_alloc(ExecmemTypes type, uint64_t size, uint64_t& out_ptr);

// 原型：void execmem_free(void *ptr); 无返回值
void execmem_free(Assembler* a, KModErr& out_err, GpX ptr);
// execmem_free (外部封装版本)：释放内核内存，返回值为 OK 代表执行成功
KModErr execmem_free(uint64_t ptr);
}

namespace linux_older {
// 原型：void *module_alloc(unsigned long size); 返回值为 X0 寄存器
void module_alloc(Assembler* a, KModErr& out_err, GpX size);
void module_alloc(Assembler* a, KModErr& out_err, uint64_t size);
// module_alloc (外部封装版本)：申请内核内存，结果写入 out_module_region，返回值为 OK 代表执行成功
KModErr module_alloc(uint64_t size, uint64_t& out_module_region);

// 原型：void module_memfree(void *module_region); 无返回值
void module_memfree(Assembler* a, KModErr& out_err, GpX module_region);
// module_memfree (外部封装版本)：释放内核内存，返回值为 OK g'd
KModErr module_memfree(uint64_t module_region);
}

namespace linux_above_4_9_0 {
// 原型: int access_process_vm(struct task_struct *tsk, unsigned long addr, void *buf, int len, unsigned int gup_flags); 返回值为 W0 寄存器
void access_process_vm(Assembler* a, KModErr& out_err, GpX tsk, GpX addr, GpX buf, GpW len, GpW gup_flags);
void access_process_vm(Assembler* a, KModErr& out_err, GpX tsk, GpX addr, GpX buf, uint32_t len, GpW gup_flags);
}
namespace linux_older {
// 原型: int access_process_vm(struct task_struct *tsk, unsigned long addr, void *buf, int len, int write); 返回值为 W0 寄存器
void access_process_vm(Assembler* a, KModErr& out_err, GpX tsk, GpX addr, GpX buf, GpW len, GpW write);
void access_process_vm(Assembler* a, KModErr& out_err, GpX tsk, GpX addr, GpX buf, uint32_t len, GpW write);
}

// 原型：void seq_printf(struct seq_file *m, const char *f, ...); 无返回值
template <typename... Regs>
void seq_printf(Assembler* a, KModErr& out_err, GpX m, GpX f, Regs... regs) {
    auto orig = mk_args(std::forward<Regs>(regs)...);
    void seq_printf(Assembler* a, KModErr& out_err, GpX m, GpX f, const Arm64Arg* regs, int regs_count);
    seq_printf(a, out_err, m, f, orig.data(), static_cast<int>(orig.size()));
}
template <typename... Regs>
void seq_printf(Assembler* a, KModErr& out_err, GpX m, const char *f, Regs... regs) {
    auto orig = mk_args(std::forward<Regs>(regs)...);
    void seq_printf(Assembler* a, KModErr& out_err, GpX m, const char *f, const Arm64Arg* regs, int regs_count);
    seq_printf(a, out_err, m, f, orig.data(), static_cast<int>(orig.size()));
}

// 原型：int sysfs_emit(char *buf, const char *fmt, ...); 返回值为 W0 寄存器
template <typename... Regs>
void sysfs_emit(Assembler* a, KModErr& out_err, GpX buf, GpX fmt, Regs... regs) {
    auto orig = mk_args(std::forward<Regs>(regs)...);
    void sysfs_emit(Assembler* a, KModErr& out_err, GpX buf, GpX fmt, const Arm64Arg* regs, int regs_count);
    sysfs_emit(a, out_err, buf, fmt, orig.data(), static_cast<int>(orig.size()));
}
template <typename... Regs>
void sysfs_emit(Assembler* a, KModErr& out_err, char *buf, const char *fmt, Regs... regs) {
    auto orig = mk_args(std::forward<Regs>(regs)...);
    void sysfs_emit(Assembler* a, KModErr& out_err, char *buf, const char *fmt, const Arm64Arg* regs, int regs_count);
    sysfs_emit(a, out_err, buf, fmt, orig.data(), static_cast<int>(orig.size()));
}

namespace linux_above_5_6_0 {
// 原型: int pin_user_pages_fast(unsigned long start, int nr_pages, unsigned int gup_flags, struct page **pages); 返回值为 W0 寄存器
void pin_user_pages_fast(Assembler* a, KModErr& out_err, GpX start, GpW nr_pages, GpW gup_flags, GpX pages);
}

namespace linux_above_5_2_0 {
// 原型: int get_user_pages_fast(unsigned long start, int nr_pages, unsigned int gup_flags, struct page **pages); 返回值为 W0 寄存器
void get_user_pages_fast(Assembler* a, KModErr& out_err, GpX start, GpW nr_pages, GpW gup_flags, GpX pages);
}
namespace linux_older {
// 原型: int get_user_pages_fast(unsigned long start, int nr_pages, int write, struct page **pages); 返回值为 W0 寄存器
void get_user_pages_fast(Assembler* a, KModErr& out_err, GpX start, GpW nr_pages, GpW write, GpX pages);
}

// 原型: int __kprobes aarch64_insn_write(void *addr, u32 insn); 返回值为 W0 寄存器
void aarch64_insn_write(Assembler* a, KModErr& out_err, GpX addr, GpW insn);

// 原型: int __kprobes aarch64_insn_patch_text(void *addrs[], u32 insns[], int cnt); 返回值为 W0 寄存器
void aarch64_insn_patch_text(Assembler* a, KModErr & out_err, GpX addrs, GpX insns, GpW cnt);

enum class LookupFlags : uint32_t {
    LOOKUP_FOLLOW = 0x0001,	/* follow links at the end */
    LOOKUP_DIRECTORY = 0x0002,	/* require a directory */
    LOOKUP_AUTOMOUNT = 0x0004,  /* force terminal automount */
};
// 原型：int kern_path(const char *name, unsigned int flags, struct path *path); 返回值为 W0 寄存器
void kern_path(Assembler* a, KModErr& out_err, GpX name, GpW flags, GpX path);
void kern_path(Assembler* a, KModErr& out_err, GpX name, LookupFlags flags, GpX path);
void kern_path(Assembler* a, KModErr& out_err, GpX name, LookupFlags flags, uint64_t path_buf_addr);

// 原型：void path_put(const struct path *path); 无返回值
void path_put(Assembler* a, KModErr& out_err, GpX ptr_path);
void path_put(Assembler* a, KModErr& out_err, uint64_t ptr_path);

// 原型：char *d_path(const struct path *path, char *buf, int buflen); 返回值为 X0 寄存器
void d_path(Assembler* a, KModErr & out_err, GpX path, GpX buf, GpW buflen);
void d_path(Assembler* a, KModErr & out_err, GpX path, GpX buf, uint32_t buflen);

// 原型: struct pid *find_get_pid(pid_t nr); 返回值为 X0 寄存器
void find_get_pid(Assembler* a, KModErr & out_err, GpW nr);
// find_get_pid (外部封装版本)：结果写入 out_struct_pid（未找到为 0），返回值为 OK 代表执行成功
// 注意：若 out_struct_pid 非 0，则使用完毕后必须调用 put_pid() 释放引用。
KModErr find_get_pid(uint32_t nr, uint64_t& out_struct_pid);

// 原型: void put_pid(struct pid *pid)，无返回值
void put_pid(Assembler* a, KModErr & out_err, GpX pid);
// put_pid (外部封装版本)：返回值为 OK 代表执行成功
KModErr put_pid(uint64_t struct_pid_ptr);

// 原型：struct pid *find_vpid(int nr); 返回值为 X0 寄存器
void find_vpid(Assembler* a, KModErr& out_err, GpW nr);

// 原型：pid_t pid_vnr(struct pid *pid); 返回值为 X0 寄存器
void pid_vnr(Assembler* a, KModErr& out_err, GpX pid);

namespace linux_above_5_3_0 {
void force_sig(Assembler* a, KModErr& out_err, GpW sig);
void force_sig(Assembler* a, KModErr& out_err, uint32_t sig);
}
namespace linux_older {
void force_sig(Assembler* a, KModErr& out_err, GpW sig, GpX task);
void force_sig(Assembler* a, KModErr& out_err, uint32_t sig, GpX task);
}

void kill_pid(Assembler* a, KModErr& out_err, GpX pid, GpW sig, GpW priv);
void kill_pid(Assembler* a, KModErr& out_err, GpX pid, uint32_t sig, uint32_t priv);

namespace linux_above_4_19_0 {
enum class PidType : uint32_t {
	PIDTYPE_PID = 0,
	PIDTYPE_TGID,
	PIDTYPE_PGID,
	PIDTYPE_SID,
	PIDTYPE_MAX,
};
// 原型: struct task_struct *pid_task(struct pid *pid, enum pid_type type); 返回值为 X0 寄存器
void pid_task(Assembler* a, KModErr& out_err, GpX pid, GpW type);
void pid_task(Assembler* a, KModErr& out_err, GpX pid, PidType type);
// pid_task (外部封装版本)：结果写入 out_struct_task（未找到为 0），返回值为 OK 代表执行成功
KModErr pid_task(uint64_t struct_pid_ptr, PidType type, uint64_t& out_struct_task);
}
namespace linux_older {
enum class PidType : uint32_t {
	PIDTYPE_PID = 0,
	PIDTYPE_PGID,
	PIDTYPE_SID,
	PIDTYPE_MAX
};
// 原型: struct task_struct *pid_task(struct pid *pid, enum pid_type type); 返回值为 X0 寄存器
void pid_task(Assembler* a, KModErr& out_err, GpX pid, GpW type);
void pid_task(Assembler* a, KModErr& out_err, GpX pid, PidType type);
// pid_task (外部封装版本, 内核 < 4.19.0)：结果写入 out_struct_task（未找到为 0），返回值为 OK 代表执行成功
KModErr pid_task(uint64_t struct_pid_ptr, PidType type, uint64_t& out_struct_task);
}

// 原型：struct proc_dir_entry *proc_mkdir(const char *name, struct proc_dir_entry *parent); 返回值为 X0 寄存器
void proc_mkdir(Assembler* a, KModErr& out_err, GpX name, GpX parent);


namespace linux_above_5_6_0 {
// 原型：struct proc_dir_entry *proc_create(const char *name, umode_t mode, struct proc_dir_entry *parent, const struct proc_ops *proc_ops); 返回值为 X0 寄存器
void proc_create(Assembler* a, KModErr& out_err, GpX name, GpW mode, GpX parent, GpX proc_fops);

// 原型：struct proc_dir_entry *proc_create_data(const char *name, umode_t mode, struct proc_dir_entry *parent, const struct proc_ops *proc_ops, void *data); 返回值为 X0 寄存器
void proc_create_data(Assembler* a, KModErr& out_err, GpX name, GpW mode, GpX parent, GpX proc_ops, GpX data);
}

namespace linux_older {
// 原型：struct proc_dir_entry *proc_create(const char *name, umode_t mode, struct proc_dir_entry *parent, const struct file_operations *proc_fops); 返回值为 X0 寄存器
void proc_create(Assembler* a, KModErr& out_err, GpX name, GpW mode, GpX parent, GpX proc_fops);

// 原型：struct proc_dir_entry *proc_create_data(const char *name, umode_t mode, struct proc_dir_entry *parent, const struct file_operations *proc_fops, void *data); 返回值为 X0 寄存器
void proc_create_data(Assembler* a, KModErr& out_err, GpX name, GpW mode, GpX parent, GpX proc_ops, GpX data);
}

// 原型：void proc_remove(struct proc_dir_entry *de); 无返回值
void proc_remove(Assembler* a, KModErr& out_err, GpX de);

// 原型：int vfs_fstat(unsigned int fd, struct kstat *stat); 返回值为 W0 寄存器
void vfs_fstat(Assembler* a, KModErr& out_err, GpW fd, GpX stat);

// 原型：int misc_register(struct miscdevice *misc); 返回值为 W0 寄存器
// 原型：void misc_deregister(struct miscdevice *misc); 无返回值
void misc_register(Assembler* a, KModErr& out_err, GpX misc);
void misc_deregister(Assembler* a, KModErr& out_err, GpX misc);

// 原型：void down_write(struct rw_semaphore *sem); 无返回值
// 原型：void up_read(struct rw_semaphore *sem); 无返回值
void down_write(Assembler* a, KModErr& out_err, GpX sem);
void up_read(Assembler* a, KModErr& out_err, GpX sem);

// 原型：void mutex_lock(struct mutex *lock); 无返回值
// 原型：void mutex_unlock(struct mutex *lock); 无返回值
void mutex_lock(Assembler* a, KModErr& out_err, GpX lock);
void mutex_unlock(Assembler* a, KModErr& out_err, GpX lock);

// 原型：void ihold(struct inode *inode); 无返回值
void ihold(Assembler* a, KModErr& out_err, GpX inode);

// 原型：struct inode *igrab(struct inode *inode); 返回值为 X0 寄存器
void igrab(Assembler* a, KModErr& out_err, GpX inode);

// 原型：void iput(struct inode *inode); 无返回值
void iput(Assembler* a, KModErr& out_err, GpX inode);

// 原型：void __mark_inode_dirty(struct inode *inode, int flags); 无返回值
void __mark_inode_dirty(Assembler* a, KModErr& out_err, GpX inode, GpW flags);
void __mark_inode_dirty(Assembler* a, KModErr& out_err, GpX inode, uint32_t flags);
void __mark_inode_dirty(Assembler* a, KModErr& out_err, uint64_t inode_kaddr, uint32_t flags);

// 原型：void local_irq_save(uint64_t & out_flags); 无返回值
// 原型：void local_irq_restore(uint64_t flags); 无返回值
void local_irq_save(Assembler* a, GpX out_store_flags_reg);
void local_irq_restore(Assembler* a, GpX flags);

// 原型：int invalidate_inode_pages2(struct address_space *mapping); 返回值为 W0 寄存器
void invalidate_inode_pages2(Assembler* a, KModErr& out_err, GpX mapping);

// 原型：struct kprobe *get_kprobe(void *addr); 返回值为 X0 寄存器
void get_kprobe(Assembler* a, KModErr& out_err, GpX addr);

// 原型：int apply_to_page_range(struct mm_struct *mm, unsigned long addr, unsigned long size, pte_fn_t fn, void *data); 返回值为 W0 寄存器
void apply_to_page_range(Assembler* a, KModErr& out_err, GpX mm, GpX addr, GpX size, GpX fn, GpX data);

// 原型：int apply_to_existing_page_range(struct mm_struct *mm, unsigned long addr, unsigned long size, pte_fn_t fn, void *data); 返回值为 W0 寄存器
void apply_to_existing_page_range(Assembler* a, KModErr& out_err, GpX mm, GpX addr, GpX size, GpX fn, GpX data);

// 原型：#define PHYS_OFFSET 返回值为 X0 寄存器
KModErr get_PHYS_OFFSET(uint64_t & result);
// 原型：#define PAGE_OFFSET 返回值为 X0 寄存器
KModErr get_PAGE_OFFSET(uint64_t & result);
// 原型：phys_addr_t virt_to_phys(const volatile void *x); 返回值为 X0 寄存器
KModErr virt_to_phys(uint64_t virt_kaddr, uint64_t & result);
// 原型：void *phys_to_virt(phys_addr_t x); 返回值为 X0 寄存器
void phys_to_virt(Assembler* a, KModErr& out_err, GpX phys_addr);
KModErr phys_to_virt(uint64_t phys_addr, uint64_t & result);

// 原型：#define vmemmap 返回值为 X0 寄存器
KModErr get_vmemmap(uint64_t & result);

// 原型：#define __page_to_pfn(page) 返回值为 X0 寄存器
KModErr android_arm64_page_to_pfn(uint64_t page, uint64_t & result);

// 原型：#define __pfn_to_phys(pfn) 返回值为 X0 寄存器
KModErr pfn_to_phys(uint64_t pfn, uint64_t & result);

// 原型：void *vmalloc(unsigned long size); 返回值为 X0 寄存器
void vmalloc(Assembler* a, KModErr& out_err, GpX size);
void vmalloc(Assembler* a, KModErr& out_err, uint64_t size);

// 原型：void vfree(const void *addr); 无返回值
void vfree(Assembler* a, KModErr& out_err, GpX addr);
void vfree(Assembler* a, KModErr& out_err, uint64_t addr);

// 原型：struct page *vmalloc_to_page(const void *addr); 返回值为 X0 寄存器
void vmalloc_to_page(Assembler* a, KModErr& out_err, GpX addr);
void vmalloc_to_page(Assembler* a, KModErr& out_err, uint64_t addr);

// 原型：unsigned long vmalloc_to_pfn(const void *addr); 返回值为 X0 寄存器
void vmalloc_to_pfn(Assembler* a, KModErr& out_err, GpX addr);
void vmalloc_to_pfn(Assembler* a, KModErr& out_err, uint64_t addr);

// 原型：#define pfn_pte(pfn, prot); 返回值为 X0 寄存器
void pfn_pte(Assembler* a, GpX pfn, GpX prot);
void pfn_pte(Assembler* a, GpX pfn, uint64_t prot_val);

namespace linux_above_4_17_0 {
// 原型：struct page *selinux_kernel_status_page(struct selinux_state *state); 返回值为 X0 寄存器
void selinux_kernel_status_page(Assembler* a, KModErr& out_err, GpX state);
}

namespace linux_older {
// 原型：struct page *selinux_kernel_status_page(void); 返回值为 X0 寄存器
void selinux_kernel_status_page(Assembler* a, KModErr& out_err);
}

// 原型：int security_secctx_to_secid(char *secdata, u32 seclen, u32 *secid); 返回值为 W0 寄存器
void security_secctx_to_secid(Assembler* a, KModErr& out_err, GpX secdata, GpW seclen, GpX secid);
void security_secctx_to_secid(Assembler* a, KModErr& out_err, GpX secdata, uint32_t seclen, GpX secid);
void security_secctx_to_secid(Assembler* a, KModErr& out_err, GpX secdata, uint32_t seclen, uint64_t secid);

// 原型：int security_secid_to_secctx(u32 secid, char **secdata, u32 *seclen); 返回值为 W0 寄存器
void security_secid_to_secctx(Assembler* a, KModErr& out_err, GpW secid, GpX secdata, GpX seclen);
void security_secid_to_secctx(Assembler* a, KModErr& out_err, uint32_t secid, GpX secdata, GpX seclen);
void security_secid_to_secctx(Assembler* a, KModErr& out_err, uint32_t secid, uint64_t secdata, uint64_t seclen);

// 原型：void security_release_secctx(char *secdata, u32 seclen) 无返回值
void security_release_secctx(Assembler* a, KModErr& out_err, GpX secdata, GpW seclen);
void security_release_secctx(Assembler* a, KModErr& out_err, GpX secdata, uint32_t seclen);
void security_release_secctx(Assembler* a, KModErr& out_err, uint64_t secdata, uint32_t seclen);

// 原型：struct cred *prepare_kernel_cred(struct task_struct *daemon); 返回值为 X0 寄存器
void prepare_kernel_cred(Assembler* a, KModErr& out_err, GpX daemon);
// prepare_kernel_cred (外部封装版本)：结果写入 out_struct_cred（失败为 0），返回值为 OK 代表执行成功
KModErr prepare_kernel_cred(uint64_t daemon_task, uint64_t& out_struct_cred);

// 原型：struct cred *prepare_creds(void); 返回值为 X0 寄存器
void prepare_creds(Assembler* a, KModErr& out_err);

// 原型：int commit_creds(struct cred *new); 返回值为 W0 寄存器
void commit_creds(Assembler* a, KModErr& out_err, GpX _new);

// 原型：void abort_creds(struct cred *new); 无返回值
void abort_creds(Assembler* a, KModErr& out_err, GpX _new);

// 原型：void *vmap(struct page **pages, unsigned int count, unsigned long flags, pgprot_t prot); 返回值为 X0 寄存器
void vmap(Assembler* a, KModErr& out_err, GpX pages, GpW count, GpX flags, GpX prot);

// 原型：void vunmap(const void *addr); 无返回值
void vunmap(Assembler* a, KModErr& out_err, GpX addr);

// 原型：unsigned long vm_mmap(struct file *file, unsigned long addr, unsigned long len, unsigned long prot, unsigned long flag, unsigned long offset); 返回值为 X0 寄存器
void vm_mmap(Assembler* a, KModErr& out_err, GpX file, GpX addr, GpX len, GpX prot, GpX flag, GpX offset);

// 原型：struct block_device *I_BDEV(struct inode *inode); 返回值为 X0 寄存器
void I_BDEV(Assembler* a, KModErr& out_err, GpX inode);
void I_BDEV(Assembler* a, KModErr& out_err, uint64_t inode_kaddr);

// 原型：void dump_stack(void); 无返回值
void dump_stack(Assembler* a, KModErr& out_err);

namespace linux_above_3_15_0 {
// 原型：int tracepoint_probe_register(struct tracepoint *tp, void *probe, void *data); 返回值为 W0 寄存器
void tracepoint_probe_register(Assembler* a, KModErr& out_err, GpX tp, GpX probe, GpX data);

// 原型：int tracepoint_probe_unregister(struct tracepoint *tp, void *probe, void *data); 返回值为 W0 寄存器
void tracepoint_probe_unregister(Assembler* a, KModErr& out_err, GpX tp, GpX probe, GpX data);
}

namespace linux_older {
// 原型：int tracepoint_probe_register(const char *name, void *probe, void *data); 返回值为 W0 寄存器
void tracepoint_probe_register(Assembler* a, KModErr& out_err, GpX name, GpX probe, GpX data);

// 原型：int tracepoint_probe_unregister(const char *name, void *probe, void *data); 返回值为 W0 寄存器
void tracepoint_probe_unregister(Assembler* a, KModErr& out_err, GpX name, GpX probe, GpX data);
}

namespace linux_above_5_10_0 {
// 原型：struct btf *bpf_get_btf_vmlinux(void); 返回值为 X0 寄存器
void bpf_get_btf_vmlinux(Assembler* a, KModErr& out_err);

// 原型：const struct btf_type *btf_type_by_id(const struct btf *btf, u32 type_id); 返回值为 X0 寄存器
void btf_type_by_id(Assembler* a, KModErr& out_err, GpX btf, GpW type_id);
void btf_type_by_id(Assembler* a, KModErr& out_err, GpX btf, uint32_t type_id);
void btf_type_by_id(Assembler* a, KModErr& out_err, uint64_t btf, uint32_t type_id);

// 原型：int btf_find_by_name_kind(const struct btf *btf, const char *name, u8 kind); 返回值为 X0 寄存器（仅低 32 位有效：> 0 为 type_id，<= 0 为内核错误码）
void btf_find_by_name_kind(Assembler* a, KModErr& out_err, GpX btf, GpX name, GpW kind);
void btf_find_by_name_kind(Assembler* a, KModErr& out_err, GpX btf, GpX name, uint32_t kind);
void btf_find_by_name_kind(Assembler* a, KModErr& out_err, uint64_t btf, GpX name, uint32_t kind);

// 原型：const char *btf_name_by_offset(const struct btf *btf, u32 offset); 返回值为 X0 寄存器（NULL 表示 offset 非法）
void btf_name_by_offset(Assembler* a, KModErr& out_err, GpX btf, GpW name_off);
void btf_name_by_offset(Assembler* a, KModErr& out_err, GpX btf, uint32_t name_off);
void btf_name_by_offset(Assembler* a, KModErr& out_err, uint64_t btf, uint32_t name_off);
}

namespace linux_older {
// 原型：struct files_struct *dup_fd(struct files_struct *oldf, int *errorp); 返回值为 X0 寄存器
void dup_fd(Assembler* a, KModErr& out_err, GpX oldf, GpX errorp);
void dup_fd(Assembler* a, KModErr& out_err, uint64_t oldf, uint64_t errorp);
}

namespace linux_above_5_9_0 {
// 原型：struct files_struct *dup_fd(struct files_struct *oldf, unsigned int max_fds, int *errorp); 返回值为 X0 寄存器
void dup_fd(Assembler* a, KModErr& out_err, GpX oldf, GpW max_fds, GpX errorp);
void dup_fd(Assembler* a, KModErr& out_err, GpX oldf, uint32_t max_fds, GpX errorp);
void dup_fd(Assembler* a, KModErr& out_err, uint64_t oldf, uint32_t max_fds, uint64_t errorp);
}

namespace linux_above_6_12_0 {
// 原型：struct files_struct *dup_fd(struct files_struct *oldf, struct fd_range *punch_hole); 返回值为 X0 寄存器
struct FdRange {
    uint32_t from;
    uint32_t to;
};
void dup_fd(Assembler* a, KModErr& out_err, GpX oldf, GpX punch_hole);
void dup_fd(Assembler* a, KModErr& out_err, uint64_t oldf, uint64_t punch_hole);
}

} // namespace export_symbol
} // namespace kernel_module