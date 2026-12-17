#pragma once
#include <algorithm>
#include <cstdint>
#include <cstddef>
#include <vector>
#include "kernel_module_kit_umbrella.h"
#include "find_func_arg_size.h"

namespace kernel_module {

/***************************************************************************
 * 分析内核函数指定参数的访问宽度（4 或 8 字节）
 *
 * 说明：读取并反汇编函数入口处的指令，顺序查找指定参数寄存器，首次被有效读取的位置，根据寄存器宽度判断参数访问宽度：
 *       Wn 对应 4 字节，Xn 对应 8 字节。
 * 参数：
 *       entry_kaddr  函数入口内核地址
 *       func_size    函数字节长度，传 0 时使用默认反汇编窗口
 *                    （最多 kMaxDisasmBytes 字节）
 *       arg_index    参数索引，从 0 开始，0 对应 X0/W0
 *       out_size     输出参数访问宽度，4（Wn）或 8（Xn），uint32_t
 * 返回：
 *       OK                         分析成功
 *       ERR_MODULE_PARAM           参数非法
 *       ERR_MODULE_INSN_NOT_SUPPORT 未找到指定参数寄存器的有效读取指令
 *       其它值                     read_kernel_mem 返回的错误码
 ***************************************************************************/
static KModErr find_kernel_func_arg_size(uint64_t entry_kaddr, uint64_t func_size, int arg_index, uint32_t& out_size) {
    // 最多反汇编 50 条指令，避免读入过多内核文本
    constexpr uint64_t kMaxDisasmBytes = 4 * 50;

    out_size = 0;
    if (!entry_kaddr || arg_index < 0 || arg_index > 30) return KModErr::ERR_MODULE_PARAM;

    // func_size 未知时使用默认窗口；已知时按实际长度裁剪，但不超过上限
    uint64_t read_size = func_size ? std::min(func_size, kMaxDisasmBytes) : kMaxDisasmBytes;
    read_size = std::max<uint64_t>(read_size, 4);
    read_size &= ~static_cast<uint64_t>(3); // 指令 4 字节对齐
    if (read_size > UINT32_MAX) return KModErr::ERR_MODULE_PARAM;

    std::vector<char> file_buf(static_cast<size_t>(read_size), 0);
    RETURN_IF_ERROR(read_kernel_mem(entry_kaddr, file_buf.data(), static_cast<uint32_t>(file_buf.size())));

    size_t arg_size = 0;
    if (!a64_find_func_arg_size::find_func_arg_size(file_buf, 0, file_buf.size(), arg_index, arg_size)) {
        return KModErr::ERR_MODULE_INSN_NOT_SUPPORT;
    }
    out_size = static_cast<uint32_t>(arg_size);
    return KModErr::OK;
}

} // namespace kernel_module
