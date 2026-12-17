package com.linux.permissionmanager.localadb;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * 常驻 adb shell 会话：脚本写进 stdin 后不关闭，会话一直常驻，
 * 脚本里 setsid 出去的子进程靠这个会话的 stdout 活着。
 * 脚本被包进子 shell 执行，所以脚本自己 exit / exec 重定向都带不走会话；
 * 结束时由外层补一个带退出码的 doneMarker，shell 真先断开（意外退出 / 被 kill）也会回调。
 */
public final class AdbShellSession {

    public interface FinishCallback {
        /** sawDoneMarker=false 表示 shell 先断开，脚本可能没跑完；exitCode 拿不到时为 -1。 */
        void onFinished(boolean sawDoneMarker, int exitCode);
    }

    // 不主动结束的会话都留在这里，避免进程对象被回收后成孤儿。
    private static final List<AdbShellSession> heldSessions = Collections.synchronizedList(new ArrayList<>());
    // 与 ShellUtils 的结束标志同一格式：doneMarker rc=N
    private static final String RC_PREFIX = "rc=";

    private final Process process;
    private final OutputStream stdin;
    // 主动关闭（用户断开配对等）后不再回调 onFinished，否则事后还会弹一次「加载出错」。
    private volatile boolean closed;
    // 回调握着 LogDialog -> Activity，结束/关闭时立刻置空，别把界面拖在内存里。
    private volatile AdbManager.LineCallback lineCallback;
    private volatile FinishCallback finishCallback;

    private AdbShellSession(Process process) throws Exception {
        this.process = process;
        this.stdin = process.getOutputStream();
    }

    public static AdbShellSession start(Process process, String script, String doneMarker, AdbManager.LineCallback lineCallback, FinishCallback callback) throws Exception {
        AdbShellSession session = new AdbShellSession(process);
        session.lineCallback = lineCallback;
        session.finishCallback = callback;
        // 必须先登记再起线程：进程可能立刻断开，读取线程收尾时会把会话从列表里摘掉。
        heldSessions.add(session);
        // 读取线程先起来：之后写 stdin 时远端输出一直有人排空，不会把 socket 缓冲憋死。
        session.startReader(doneMarker);
        session.writeScript(scriptWithDoneMarker(script, doneMarker));
        return session;
    }

    public void close() {
        closed = true;
        lineCallback = null;
        finishCallback = null;
        try {
            stdin.close();
        } catch (Exception ignored) {
        }
        try {
            process.destroy();
        } catch (Exception ignored) {
        }
    }

    public static void closeAll() {
        List<AdbShellSession> snapshot;
        synchronized (heldSessions) {
            snapshot = new ArrayList<>(heldSessions);
            heldSessions.clear();
        }
        for (AdbShellSession session : snapshot) {
            session.close();
        }
    }

    /** 子 shell 包一层，脚本里的 exit 带不走会话；末尾补带退出码的标志，脚本中途 exit 也不会漏。 */
    private static String scriptWithDoneMarker(String script, String doneMarker) {
        String content = script.endsWith("\n") ? script : script + "\n";
        if (doneMarker == null || doneMarker.isEmpty()) return content;
        return "(\n" + content + ") ; rc=$? ; echo \"" + doneMarker + " " + RC_PREFIX + "$rc\"\n";
    }

    private void writeScript(String script) {
        try {
            stdin.write(script.getBytes(StandardCharsets.UTF_8));
            stdin.flush();
        } catch (Exception ignored) {
            // shell 已断开，结束判定交给读取线程
        }
    }

    private void startReader(final String doneMarker) {
        Thread reader = new Thread(() -> {
            boolean sawDoneMarker = false;
            try (BufferedReader lineReader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = lineReader.readLine()) != null) {
                    // doneMarker 是内部协议，不显示到日志；收到后会话继续常驻。
                    if (!sawDoneMarker && doneMarker != null && !doneMarker.isEmpty()) {
                        int index = line.indexOf(doneMarker);
                        if (index >= 0) {
                            sawDoneMarker = true;
                            finish(true, parseExitCode(line.substring(index + doneMarker.length()).trim()));
                            continue;
                        }
                    }
                    AdbManager.LineCallback callback = lineCallback;
                    if (callback != null) callback.onLine(line);
                }
            } catch (Exception ignored) {}
            if (!sawDoneMarker) finish(false, waitExitCode());
            heldSessions.remove(this);
            close();
        }, "LocalAdb-ShellReader");
        reader.setDaemon(true);
        reader.start();
    }

    /** 只回调一次；用户主动 close() 之后不再回调，否则事后还会弹一次「加载出错」。 */
    private void finish(boolean sawDoneMarker, int exitCode) {
        FinishCallback callback = finishCallback;
        finishCallback = null;
        lineCallback = null;
        if (closed || callback == null) return;
        try {
            callback.onFinished(sawDoneMarker, exitCode);
        } catch (Exception ignored) {
        }
    }

    /** 标志形如 "doneMarker rc=0"；解析不到退出码返回 -1。 */
    private static int parseExitCode(String suffix) {
        if (!suffix.startsWith(RC_PREFIX)) return -1;
        try {
            return Integer.parseInt(suffix.substring(RC_PREFIX.length()).trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private int waitExitCode() {
        try {
            return process.waitFor(1, TimeUnit.SECONDS) ? process.exitValue() : -1;
        } catch (Exception e) {
            return -1;
        }
    }
}
