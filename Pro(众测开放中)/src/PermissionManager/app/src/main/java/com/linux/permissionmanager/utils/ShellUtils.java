package com.linux.permissionmanager.utils;

import android.content.Context;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

public class ShellUtils {

    public interface LineCallback {
        void onLine(String line);
    }

    private static final String SCRIPT_FILE_NAME = "temp_script.sh";
    private static final String RC_PREFIX = "rc=";
    /** executeScript 留在后台的会话（结束标志之后仍挂在管道上的 sh），stopAllSessions() 统一收掉。 */
    private static final List<Process> SESSIONS = new ArrayList<>();

    /**
     * @param useOuterWrapperSh true 时套一层 sh 补 doneMarker；false 表示脚本自己负责输出标志（ghost 脱离场景）
     */
    public static boolean executeScript(Context context, String scriptContent, String doneMarker, boolean useOuterWrapperSh, LineCallback callback) {
        Process process = null;
        BufferedReader reader = null;
        boolean keepSession = false;
        try {
            File scriptFile = new File(context.getCacheDir(), SCRIPT_FILE_NAME);
            try (FileOutputStream fos = new FileOutputStream(scriptFile)) {
                fos.write(scriptContent.getBytes(StandardCharsets.UTF_8));
                fos.flush();
            }
            scriptFile.setExecutable(true, false);
            // stdin 指到 /dev/null：默认管道一直开着，脚本里读 stdin 的子进程会卡住。
            ProcessBuilder processBuilder = new ProcessBuilder(buildCommand(scriptFile, doneMarker, useOuterWrapperSh));
            processBuilder.redirectErrorStream(true);
            processBuilder.redirectInput(ProcessBuilder.Redirect.from(new File("/dev/null")));
            process = processBuilder.start();
            trackSession(process);
            // 从这里开始不再收掉会话：setsid 出去的子进程靠这个 stdout 管道活着
            keepSession = true;

            reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
            boolean sawDoneMarker = false;
            int exitCode = -1;
            String line;
            while ((line = reader.readLine()) != null) {
                if (doneMarker != null && !doneMarker.isEmpty()) {
                    int index = line.indexOf(doneMarker);
                    if (index >= 0) {
                        // 结束标志是内部协议，不显示到日志
                        sawDoneMarker = true;
                        exitCode = parseExitCode(line.substring(index + doneMarker.length()).trim());
                        // 会话要留在后台：剩余输出转交排空线程，免得写满管道把子进程卡住
                        drainRemaining(reader);
                        reader = null;
                        break;
                    }
                }
                if (callback != null) callback.onLine(line);
            }

            if (!sawDoneMarker) {
                if (callback != null) callback.onLine("[!] 脚本已结束，但未收到结束标志");
                return false;
            }
            if (exitCode < 0 && process.waitFor(1, TimeUnit.SECONDS)) {
                exitCode = process.exitValue();
            }
            if (exitCode >= 0 && callback != null) callback.onLine("[Exit Code: " + exitCode + "]");
            return exitCode <= 0;
        } catch (Exception e) {
            e.printStackTrace();
            if (callback != null) callback.onLine("[Execution Error: " + e.getMessage() + "]");
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            return false;
        } finally {
            if (reader != null) closeQuietly(reader);
            if (!keepSession && process != null) {
                process.destroy();
            }
        }
    }

    private static void trackSession(Process process) {
        synchronized (SESSIONS) {
            SESSIONS.removeIf(p -> !p.isAlive());
            SESSIONS.add(process);
        }
    }

    /**
     * 收掉所有 executeScript 留在后台的会话：杀掉那些还挂着的 sh 并关流，
     * 正在读的地方（同步读或排空线程）随之结束（不会再回调）。
     * setsid 出去的守护进程不在此列，它们跟会话无关。
     */
    public static void stopAllSessions() {
        List<Process> snapshot;
        synchronized (SESSIONS) {
            snapshot = new ArrayList<>(SESSIONS);
            SESSIONS.clear();
        }
        for (Process p : snapshot) {
            // 先关流：即便有子进程还持有写端，正在阻塞的 readLine() 也能立刻退出
            closeQuietly(p.getInputStream());
            closeQuietly(p.getErrorStream());
            closeQuietly(p.getOutputStream());
            try {
                if (!p.isAlive()) continue;
                p.destroy();
                if (p.isAlive()) p.destroyForcibly();
            } catch (Exception ignored) {
            }
        }
    }

    private static void closeQuietly(Closeable stream) {
        if (stream == null) return;
        try {
            stream.close();
        } catch (Exception ignored) {
        }
    }

    private static List<String> buildCommand(File scriptFile, String doneMarker, boolean useOuterWrapperSh) {
        String path = scriptFile.getAbsolutePath();
        if (!useOuterWrapperSh) return Arrays.asList("sh", path);
        if (doneMarker == null || doneMarker.isEmpty()) return Arrays.asList("sh", path);
        // 外层 sh 只负责兜底：内层 sh 退出后补一个带退出码的标志，脚本中途 exit 也跳不过
        String command = "sh '" + path.replace("'", "'\\''") + "'; rc=$?; echo \"" + doneMarker + " " + RC_PREFIX + "$rc\"";
        return Arrays.asList("sh", "-c", command);
    }

    /**
     * 结束标志之后仍有子进程往这个管道写，停止读会把它们阻塞住：
     * 把剩下的输出交给一个只管排空的守护线程，调用方立刻返回。
     */
    private static void drainRemaining(final BufferedReader reader) {
        Thread drainer = new Thread(() -> {
            try {
                while (reader.readLine() != null) {
                    // 结束标志之后的输出不再转发到日志
                }
            } catch (Exception ignored) {
                // 会话被 stopAllSessions() 或系统收掉时读端关闭，属于正常收尾
            } finally {
                closeQuietly(reader);
            }
        }, "Script-OutputDrain");
        drainer.setDaemon(true);
        drainer.start();
    }

    /** 兜底标志形如 "rc=0"；脚本自己输出的裸标志解析不到退出码，返回 -1。 */
    private static int parseExitCode(String suffix) {
        if (!suffix.startsWith(RC_PREFIX)) return -1;
        try {
            return Integer.parseInt(suffix.substring(RC_PREFIX.length()).trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
