#pragma once
#include <cstdio>
#include <string>

namespace boot_session_utils {
// 读取本次开机的 boot_id（/proc/sys/kernel/random/boot_id 的第一行），失败返回空串
static std::string read_boot_session() {
    FILE* fp = std::fopen("/proc/sys/kernel/random/boot_id", "r");
    if (!fp) return {};

    char buf[128] = {0};
    std::fgets(buf, sizeof(buf), fp);
    std::fclose(fp);

    // 去掉行尾的 '\n' 等空白
    std::string session(buf);
    const size_t end = session.find_last_not_of(" \t\r\n");
    session.resize(end == std::string::npos ? 0 : end + 1);
    return session;
}
}
