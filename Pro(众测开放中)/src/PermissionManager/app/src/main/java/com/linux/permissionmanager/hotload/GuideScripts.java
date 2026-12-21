package com.linux.permissionmanager.hotload;

import com.linux.permissionmanager.utils.FileUtils;

import java.io.File;

public final class GuideScripts {
    public static final String DONE_MARKER = "__SKROOT_HOTLOAD_DONE__";

    private GuideScripts() {}

    public static String getCve2026_43499(File ghostSo) {
        String absPath = ghostSo.getAbsolutePath();
        return "#!/system/bin/sh\n" +
                "SCRIPT_PATH=$(realpath \"$0\")\n" +
                "if [ \"$(id -u)\" -ne 0 ]; then\n" +
                "    echo \"[+] Currently not in root privileges, requesting root authorization to rerun the script...\"\n" +
                "    echo \"[DEBUG] argv1 pre-check: $(stat -c '%s' \"$SCRIPT_PATH\" 2>&1)\"\n" +
                "    " + absPath + " \"$SCRIPT_PATH\" \"$SCRIPT_PATH\"\n" +
                "    exit 0\n" +
                "fi\n";
    }

    public static String getCve2026_98260(File ghostSo, String script) {
        byte[] ghostBytes;
        try {
            // adb shell 读不到 nativeLibraryDir，只能由 App 自己读出来再随脚本下发
            ghostBytes = FileUtils.readFileBytes(ghostSo);
        } catch (Exception e) {
            return "";
        }

        final String shPath = "/data/local/tmp/skroot_cve98260.sh";
        final String soPath = "/data/local/tmp/skroot_cve98260.so";
        final String heredocTag = "__SKROOT_98260_PAYLOAD_EOF__";
        final String soHeredocTag = "__SKROOT_98260_SO_EOF__";
        String scriptText = script.endsWith("\n") ? script : script + "\n";
        String soBase64 = FileUtils.toBase64Lines(ghostBytes, 76);

        return "#!/system/bin/sh\n" +
                "SH_PATH=\"" + shPath + "\"\n" +
                "SO_PATH=\"" + soPath + "\"\n" +
                "\n" +
                "echo \"[+] Releasing script to $SH_PATH ...\"\n" +
                "rm -f \"$SH_PATH\" \"$SH_PATH.ko\" 2>/dev/null\n" +
                "cat > \"$SH_PATH\" << '" + heredocTag + "'\n" +
                scriptText +
                heredocTag + "\n" +
                "if [ ! -s \"$SH_PATH\" ]; then\n" +
                "    echo \"[!] Failed to release script: $SH_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SH_PATH\"\n" +
                "\n" +
                "echo \"[+] Releasing exploit to $SO_PATH ...\"\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                "base64 -d > \"$SO_PATH\" << '" + soHeredocTag + "'\n" +
                soBase64 +
                soHeredocTag + "\n" +
                "if [ \"$(stat -c '%s' \"$SO_PATH\" 2>/dev/null)\" != \"" + ghostBytes.length + "\" ]; then\n" +
                "    echo \"[!] Failed to release exploit: $SO_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SO_PATH\"\n" +
                "\n" +
                // stdin 要显式指到 /dev/null：shell 常驻后 stdin 不再关闭，否则子进程读 stdin 会一直卡住
                "\"$SO_PATH\" auto \"$SH_PATH\" < /dev/null\n" +
                "SO_RC=$?\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                // 标志由外层子 shell 补（带 SO_RC），脚本自己只把退出码带出去
                "exit $SO_RC\n";
    }

    /**
     * 调试版：把 "$SO_PATH" auto "$SH_PATH" 的 stdout/stderr 通过 tee 同时落盘到
     * /sdcard/98260.txt 并回显到 adb shell 会话（即执行时的日志对话框）。
     * 仅为排查问题临时使用
     */
    public static String getCve2026_98260_Debug(File ghostSo, String script) {
        final String debugLog = "/sdcard/98260.txt";

        byte[] ghostBytes;
        try {
            ghostBytes = FileUtils.readFileBytes(ghostSo);
        } catch (Exception e) {
            return "";
        }

        final String shPath = "/data/local/tmp/skroot_cve98260.sh";
        final String soPath = "/data/local/tmp/skroot_cve98260.so";
        final String rcPath = "/data/local/tmp/skroot_cve98260.rc";
        final String heredocTag = "__SKROOT_98260_PAYLOAD_EOF__";
        final String soHeredocTag = "__SKROOT_98260_SO_EOF__";
        String scriptText = script.endsWith("\n") ? script : script + "\n";
        String soBase64 = FileUtils.toBase64Lines(ghostBytes, 76);

        return "#!/system/bin/sh\n" +
                "SH_PATH=\"" + shPath + "\"\n" +
                "SO_PATH=\"" + soPath + "\"\n" +
                "DEBUG_LOG=\"" + debugLog + "\"\n" +
                "RC_FILE=\"" + rcPath + "\"\n" +
                "\n" +
                "echo \"[+] Releasing script to $SH_PATH ...\"\n" +
                "rm -f \"$SH_PATH\" \"$SH_PATH.ko\" 2>/dev/null\n" +
                "cat > \"$SH_PATH\" << '" + heredocTag + "'\n" +
                scriptText +
                heredocTag + "\n" +
                "if [ ! -s \"$SH_PATH\" ]; then\n" +
                "    echo \"[!] Failed to release script: $SH_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SH_PATH\"\n" +
                "\n" +
                "echo \"[+] Releasing exploit to $SO_PATH ...\"\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                "base64 -d > \"$SO_PATH\" << '" + soHeredocTag + "'\n" +
                soBase64 +
                soHeredocTag + "\n" +
                "if [ \"$(stat -c '%s' \"$SO_PATH\" 2>/dev/null)\" != \"" + ghostBytes.length + "\" ]; then\n" +
                "    echo \"[!] Failed to release exploit: $SO_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SO_PATH\"\n" +
                "\n" +
                // 运行前先把上一轮 panic 的 pstore 留档，避免本轮再崩把旧记录顶掉
                "cp /sys/fs/pstore/console-ramoops-0 /sdcard\n" +
                "cp /sys/fs/pstore/console-ramoop /sdcard\n" +
                "\n" +
                "echo \"[+] Running exploit, log -> $DEBUG_LOG ...\"\n" +
                "{\n" +
                "    echo \"===== start uid=$(id -u) =====\"\n" +
                "    echo \"[cmd] $SO_PATH auto $SH_PATH\"\n" +
                "} > \"$DEBUG_LOG\" 2>&1\n" +
                // mksh 没有 PIPESTATUS：管道会让 $? 变成 tee 的退出码，真实退出码在子 shell 里单独落盘带出来
                "rm -f \"$RC_FILE\" 2>/dev/null\n" +
                "{\n" +
                // stdin 要显式指到 /dev/null：shell 常驻后 stdin 不再关闭，否则子进程读 stdin 会一直卡住
                "    \"$SO_PATH\" auto \"$SH_PATH\" 2>&1 < /dev/null\n" +
                "    echo $? > \"$RC_FILE\"\n" +
                // tee 无用户态缓冲，写一行吐一行；落盘以 shell 身份完成，不需要 root 再碰 /sdcard
                "} | tee -a \"$DEBUG_LOG\"\n" +
                "SO_RC=$(cat \"$RC_FILE\" 2>/dev/null)\n" +
                "echo \"[+] exit code: ${SO_RC:-1}\" >> \"$DEBUG_LOG\"\n" +
                "echo \"[+] Exploit finished (rc=${SO_RC:-1}), log saved to $DEBUG_LOG\"\n" +
                "sync\n" +
                "rm -f \"$SO_PATH\" \"$RC_FILE\" 2>/dev/null\n" +
                "exit ${SO_RC:-1}\n";
    }

    public static String getCve2026_99491(File ghostSo, String script) {
        byte[] ghostBytes;
        try {
            // adb shell 读不到 nativeLibraryDir，只能由 App 自己读出来再随脚本下发
            ghostBytes = FileUtils.readFileBytes(ghostSo);
        } catch (Exception e) {
            return "";
        }

        final String shPath = "/data/local/tmp/skroot_cve99491.sh";
        final String soPath = "/data/local/tmp/skroot_cve99491.so";
        final String heredocTag = "__SKROOT_99491_PAYLOAD_EOF__";
        final String soHeredocTag = "__SKROOT_99491_SO_EOF__";
        String scriptText = script.endsWith("\n") ? script : script + "\n";
        String soBase64 = FileUtils.toBase64Lines(ghostBytes, 76);

        return "#!/system/bin/sh\n" +
                "SH_PATH=\"" + shPath + "\"\n" +
                "SO_PATH=\"" + soPath + "\"\n" +
                "\n" +
                "echo \"[+] Releasing script to $SH_PATH ...\"\n" +
                "rm -f \"$SH_PATH\" \"$SH_PATH.ko\" 2>/dev/null\n" +
                "cat > \"$SH_PATH\" << '" + heredocTag + "'\n" +
                scriptText +
                heredocTag + "\n" +
                "if [ ! -s \"$SH_PATH\" ]; then\n" +
                "    echo \"[!] Failed to release script: $SH_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SH_PATH\"\n" +
                "\n" +
                "echo \"[+] Releasing exploit to $SO_PATH ...\"\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                "base64 -d > \"$SO_PATH\" << '" + soHeredocTag + "'\n" +
                soBase64 +
                soHeredocTag + "\n" +
                "if [ \"$(stat -c '%s' \"$SO_PATH\" 2>/dev/null)\" != \"" + ghostBytes.length + "\" ]; then\n" +
                "    echo \"[!] Failed to release exploit: $SO_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SO_PATH\"\n" +
                "\n" +
                // stdin 要显式指到 /dev/null：shell 常驻后 stdin 不再关闭，否则子进程读 stdin 会一直卡住
                "\"$SO_PATH\" \"$SH_PATH\" < /dev/null\n" +
                "SO_RC=$?\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                // 标志由外层子 shell 补（带 SO_RC），脚本自己只把退出码带出去
                "exit $SO_RC\n";
    }

    public static String getCve2026_145930(File ghostSo, String script) {
        byte[] ghostBytes;
        try {
            // adb shell 读不到 nativeLibraryDir，只能由 App 自己读出来再随脚本下发
            ghostBytes = FileUtils.readFileBytes(ghostSo);
        } catch (Exception e) {
            return "";
        }

        final String shPath = "/data/local/tmp/skroot_cve14593.sh";
        final String soPath = "/data/local/tmp/skroot_cve14593.so";
        final String koPath = "/data/local/tmp/skroot_cve14593.sh.ko";
        final String heredocTag = "__SKROOT_14593_PAYLOAD_EOF__";
        final String soHeredocTag = "__SKROOT_14593_SO_EOF__";
        String scriptText = script.endsWith("\n") ? script : script + "\n";
        String soBase64 = FileUtils.toBase64Lines(ghostBytes, 76);

        return "#!/system/bin/sh\n" +
                "SH_PATH=\"" + shPath + "\"\n" +
                "SO_PATH=\"" + soPath + "\"\n" +
                "KO_PATH=\"" + koPath + "\"\n" +
                "\n" +
                "echo \"[+] Releasing script to $SH_PATH ...\"\n" +
                "rm -f \"$SH_PATH\" \"$SH_PATH.ko\" 2>/dev/null\n" +
                "cat > \"$SH_PATH\" << '" + heredocTag + "'\n" +
                scriptText +
                heredocTag + "\n" +
                "if [ ! -s \"$SH_PATH\" ]; then\n" +
                "    echo \"[!] Failed to release script: $SH_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SH_PATH\"\n" +
                "\n" +
                "echo \"[+] Releasing exploit to $SO_PATH ...\"\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                "base64 -d > \"$SO_PATH\" << '" + soHeredocTag + "'\n" +
                soBase64 +
                soHeredocTag + "\n" +
                "if [ \"$(stat -c '%s' \"$SO_PATH\" 2>/dev/null)\" != \"" + ghostBytes.length + "\" ]; then\n" +
                "    echo \"[!] Failed to release exploit: $SO_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "chmod 755 \"$SO_PATH\"\n" +
                "\n" +
                "echo \"[+] Releasing ko by running $SH_PATH ...\"\n" +
                "rm -f \"$KO_PATH\" 2>/dev/null\n" +
                "\"$SH_PATH\" < /dev/null\n" +
                "rm -f \"$SH_PATH\" 2>/dev/null\n" +
                "if [ ! -s \"$KO_PATH\" ]; then\n" +
                "    echo \"[!] Failed to release ko: $KO_PATH\"\n" +
                "    exit 1\n" +
                "fi\n" +
                "\n" +
                // stdin 要显式指到 /dev/null：shell 常驻后 stdin 不再关闭，否则子进程读 stdin 会一直卡住
                "\"$SO_PATH\" \"$KO_PATH\" < /dev/null\n" +
                "SO_RC=$?\n" +
                "rm -f \"$SO_PATH\" 2>/dev/null\n" +
                // 标志由外层子 shell 补（带 SO_RC），脚本自己只把退出码带出去
                "exit $SO_RC\n";
    }
}
