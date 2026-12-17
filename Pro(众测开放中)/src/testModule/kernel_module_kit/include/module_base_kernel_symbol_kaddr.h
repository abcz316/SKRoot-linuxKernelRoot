#pragma once
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

namespace kernel_module {

enum class SymbolMatchMode : uint8_t {
    Exact,      // 完全匹配
    Prefix,     // 以 name 开头
    Suffix,     // 以 name 结尾
    Substring   // name 出现在任意位置
};
struct SymbolHit {
    uint64_t addr = 0;     // 符号地址
    char name[1024] = {0}; // 命中的符号名
};

/***************************************************************************
 * 根据符号名查找内核符号地址
 * 参数:
 *   name    要查找的符号名称（以 '\0' 结尾）
 *           如果是模块符号，使用“模块名:符号名”格式，例aaa:bbbbbb
 * 
 *   out     输出参数：
 *             - uint64_t 版本返回命中符号的地址
 *             - SymbolHit 版本返回命中符号的地址和完整名称
 *   mode    符号匹配模式，仅 SymbolHit 版本支持
 * 返回: OK 表示成功找到符号；其他值为错误码，其中 ERR_MODULE_SYMBOL_NOT_EXIST 含义为内核符号不存在
 ***************************************************************************/
KModErr kallsyms_lookup_name(const char * name, uint64_t & out);
KModErr kallsyms_lookup_name(const char * name, SymbolHit & out, SymbolMatchMode mode);

/***************************************************************************
 * 查找所有匹配的内核符号
 * 参数:
 *   name    要查找的符号名称（以 '\0' 结尾）
 *           如果是模块符号，使用“模块名:符号名”格式，例aaa:bbbbbb
 * 
 *   out     输出数组：
 *             - vector<uint64_t> 版本返回所有命中符号的地址
 *             - vector<SymbolHit> 版本返回所有命中符号的地址和完整名称
 *   mode    符号匹配模式，仅 SymbolHit 数组版本支持
 * 返回: OK 表示成功找到符号；其他值为错误码，其中 ERR_MODULE_SYMBOL_NOT_EXIST 含义为内核符号不存在
 ***************************************************************************/
KModErr kallsyms_lookup_name_array(const char* name, std::vector<uint64_t>& out);
KModErr kallsyms_lookup_name_array(const char* name, std::vector<SymbolHit>& out, SymbolMatchMode mode);

/***************************************************************************
 * 获取内核函数大小
 * 参数:
 *   kaddr          内核函数内的地址
 *   symbol_size    输出：函数大小（字节）
 * 返回: OK 表示成功；其它值为错误码
 ***************************************************************************/
KModErr get_symbol_size(uint64_t kaddr, uint32_t & symbol_size);

/***************************************************************************
 * 获取sys_call_table内核地址
 * 参数: func_start_addr             输出sys_call_table内核地址
 * 返回: OK 表示成功；其它值为错误码
 ***************************************************************************/
inline KModErr get_sys_call_table_kaddr(uint64_t & kaddr) { return kallsyms_lookup_name("sys_call_table", kaddr); }

/***************************************************************************
 * 获取指定系统调用号（NR）的内核函数地址（从 sys_call_table 读取）
 *
 * 参数: syscall_nr                 系统调用号（__NR_xxx）
 *      out_syscall_func_kaddr      输出 sys_call_table[syscall_nr] 中的函数指针地址
 *
 * 返回: OK 表示成功；其他值为错误码
 ***************************************************************************/
inline KModErr get_syscall_func_kaddr(int syscall_nr, uint64_t& out_syscall_func_kaddr) {
    uint64_t table_kaddr  = 0;
    RETURN_IF_ERROR(get_sys_call_table_kaddr(table_kaddr));
    return read_kernel_mem(table_kaddr + 8 * (uint64_t)syscall_nr, &out_syscall_func_kaddr, sizeof(out_syscall_func_kaddr));
}

/***************************************************************************
 * 判断系统调用参数是否通过 struct pt_regs 传递
 *
 * 返回 true：
 *   X0 为 struct pt_regs*，系统调用参数需从 pt_regs 中读取
 *
 * 返回 false：
 *   系统调用参数直接通过寄存器传递（X0=arg0, X1=arg1, ...）
 *
 * 适用于区分不同内核 syscall 参数传递方式
 ***************************************************************************/
bool is_syscall_args_in_ptregs();

/***************************************************************************
 * 获取avc_denied内核地址
 * 
 * 说明: 因部分手机内核对avc_denied有特殊保护，不可直接 Hook，Skroot在这里提供一个特殊内核地址，可绕过厂商的特殊保护。
 * 
 * 参数: out_entry_kaddr          输出 avc_denied 函数入口内核地址
 *      out_ret_before_hook_kaddr 输出 avc_denied ret 前可安装 HOOK 的地址
 *      out_first_arg_size        输出 avc_denied 第一个参数的大小（4 或 8）
 *                                三个输出参数都可传 nullptr，传 nullptr 时跳过对应查询
 *                                4：ssid 在 W0（第 1 个参数）
 *                                8：ssid 在 W1（第 2 个参数）
 * 返回: OK 表示成功；其它值为错误码
 ***************************************************************************/
KModErr get_avc_denied_kaddr(uint64_t* out_entry_kaddr = nullptr, uint64_t* out_ret_before_hook_kaddr = nullptr, uint32_t* out_first_arg_size = nullptr);

}
