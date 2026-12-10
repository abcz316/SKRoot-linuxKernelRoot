
#pragma once

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <dirent.h>
#include <sys/types.h>

namespace process_utils {

// 判断目录名称是否为 PID
inline bool is_pid(const char* name) {
    if (!name || !*name) return false;

    for (const char* p = name; *p; ++p) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

// 判断进程名称是否匹配
inline bool match_process(pid_t pid, const char* name) {
    char path[64];
    char buf[4096];

    // 优先读取 comm
    snprintf(path, sizeof(path), "/proc/%d/comm", pid);

    FILE* fp = fopen(path, "r");
    if (fp) {
        if (fgets(buf, sizeof(buf), fp)) {
            buf[strcspn(buf, "\r\n")] = '\0';
            if (strcmp(buf, name) == 0) {
                fclose(fp);
                return true;
            }
        }
        fclose(fp);
    }

    // 再读取 cmdline 第一个参数
    snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);

    fp = fopen(path, "rb");
    if (!fp) return false;

    size_t len = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);

    if (len == 0) return false;

    buf[len] = '\0';

    if (strcmp(buf, name) == 0) return true;

    // 支持 /system/bin/surfaceflinger 这种完整路径
    const char* base = strrchr(buf, '/');
    if (base) base++;

    return strcmp(base ? base : buf, name) == 0;
}

// 获取指定进程的 UID
// 成功返回 true，失败返回 false
// out_uid 返回有效 UID（Uid 字段的第二列）
inline bool get_process_uid(const char* process_name, uid_t* out_uid) {
    if (!process_name || !*process_name || !out_uid) return false;

    DIR* dir = opendir("/proc");
    if (!dir) return false;

    struct dirent* entry;

    while ((entry = readdir(dir)) != nullptr) {
        if (!is_pid(entry->d_name)) continue;

        pid_t pid = static_cast<pid_t>(atoi(entry->d_name));
        if (pid <= 0) continue;

        if (!match_process(pid, process_name)) continue;

        char path[64];
        char line[256];

        snprintf(path, sizeof(path), "/proc/%d/status", pid);

        FILE* fp = fopen(path, "r");
        if (!fp) continue;

        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "Uid:", 4) == 0) {
                unsigned int real_uid = 0;
                unsigned int effective_uid = 0;

                if (sscanf(line + 4, "%u %u",
                           &real_uid, &effective_uid) == 2) {
                    *out_uid = static_cast<uid_t>(effective_uid);
                    fclose(fp);
                    closedir(dir);
                    return true;
                }
            }
        }

        fclose(fp);
    }

    closedir(dir);
    return false;
}

}
