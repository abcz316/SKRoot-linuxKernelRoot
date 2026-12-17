
#pragma once

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <algorithm>
#include <vector>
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

// 获取指定进程的 TGID（/proc/<pid> 对应的进程号）
// 成功返回 true，失败返回 false
inline bool get_process_tgid(const char* process_name, pid_t* out_tgid) {
    if (!process_name || !*process_name || !out_tgid) return false;

    DIR* dir = opendir("/proc");
    if (!dir) return false;

    struct dirent* entry;

    while ((entry = readdir(dir)) != nullptr) {
        if (!is_pid(entry->d_name)) continue;

        pid_t tgid = static_cast<pid_t>(atoi(entry->d_name));
        if (tgid <= 0) continue;

        if (!match_process(tgid, process_name)) continue;

        *out_tgid = tgid;
        closedir(dir);
        return true;
    }

    closedir(dir);
    return false;
}

// 判断指定 tgid 是否为目标进程
inline bool is_target_process(pid_t tgid, const char* process_name) {
    return match_process(tgid, process_name);
}

// 获取指定 uid 以下的所有 TGID，并按升序排序
inline std::vector<pid_t> find_all_tgids_by_uid_less_than_sorted(uid_t max_uid) {
    std::vector<pid_t> tgids;

    DIR* dir = opendir("/proc");
    if (!dir) return tgids;

    struct dirent* entry;
    while ((entry = readdir(dir)) != nullptr) {
        if (!is_pid(entry->d_name)) continue;

        pid_t tgid = static_cast<pid_t>(atoi(entry->d_name));
        if (tgid <= 0) continue;

        char path[64];
        char line[256];
        snprintf(path, sizeof(path), "/proc/%d/status", tgid);

        FILE* fp = fopen(path, "r");
        if (!fp) continue;

        while (fgets(line, sizeof(line), fp)) {
            if (strncmp(line, "Uid:", 4) == 0) {
                unsigned int real_uid = 0;
                unsigned int effective_uid = 0;
                if (sscanf(line + 4, "%u %u", &real_uid, &effective_uid) == 2) {
                    if (static_cast<uid_t>(effective_uid) < max_uid) {
                        tgids.push_back(tgid);
                    }
                }
                break;
            }
        }

        fclose(fp);
    }

    closedir(dir);
    std::sort(tgids.begin(), tgids.end());
    return tgids;
}

}
