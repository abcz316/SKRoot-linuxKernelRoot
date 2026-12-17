package com.android.zygotepreloadtools;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Build;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;

import androidx.annotation.RequiresApi;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;

public class MagicaRootHelper {
    public interface CompletionCallback {
        void onComplete();
    }
    public interface LineCallback {
        void onLine(String line);
    }

    private static final List<Session> SESSIONS = new ArrayList<>();

    private static final class Session {
        final Context context;
        volatile ServiceConnection connection;
        volatile RemoteProcess process;
        private boolean closed;

        Session(Context context) {
            this.context = context;
        }

        /** 解绑后服务端会一并收掉 root shell 和 resetprop。 */
        void destroyProcess() {
            RemoteProcess p = process;
            if (p != null) {
                // 先关流：即便脚本里的子进程还持有写端，两个读线程也能立刻退出
                try { p.getInputStream().close(); } catch (Throwable ignore) {}
                try { p.getErrorStream().close(); } catch (Throwable ignore) {}
                try { p.getOutputStream().close(); } catch (Throwable ignore) {}
                try {
                    if (p.isAlive()) {
                        p.destroy();
                        if (p.isAlive()) p.destroyForcibly();
                    }
                } catch (Throwable ignore) {}
            }
            close();
        }

        void close() {
            synchronized (this) {
                if (closed) return;
                closed = true;
            }
            synchronized (SESSIONS) {
                SESSIONS.remove(this);
            }
            ServiceConnection conn = connection;
            if (conn != null) safeUnbind(context, conn);
        }
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    public static void executeMagicaRootScript(Context context, String script, CompletionCallback callback) {
        executeMagicaRootScript(context, script, callback, null);
    }

    @RequiresApi(api = Build.VERSION_CODES.Q)
    public static void executeMagicaRootScript(Context context, String script, CompletionCallback callback, LineCallback lineCallback) {
        Context appContext = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        AtomicBoolean finished = new AtomicBoolean(false);
        Session session = new Session(appContext);
        ServiceConnection connection = new ServiceConnection() {
            private IRemoteService remoteService;

            @Override
            public void onServiceConnected(ComponentName name, IBinder service) {
                remoteService = IRemoteService.Stub.asInterface(service);
                new Thread(() -> {
                    IRemoteProcess remoteProcess = null;
                    try {
                        remoteProcess = remoteService.getRemoteProcess();
                    } catch (RemoteException e) {
                        e.printStackTrace();
                    }
                    if (remoteProcess == null) {
                        emitLine(lineCallback, "ERROR: remote process is null");
                        postCompleteOnce(context, finished, callback);
                        session.close();
                        return;
                    }
                    final RemoteProcess process = new RemoteProcess(remoteProcess);
                    session.process = process;

                    Thread outThread = new Thread(() -> forwardLines(process.getInputStream(), lineCallback), "Magica-stdout");
                    Thread errThread = new Thread(() -> forwardLines(process.getErrorStream(), lineCallback), "Magica-stderr");
                    try {
                        outThread.start();
                        errThread.start();
                        OutputStream stdin = process.getOutputStream();
                        writeStringChunked(stdin, script, 4096);
                        stdin.flush();
                        stdin.close();

                        process.waitFor();

                        outThread.join();
                        errThread.join();

                        postCompleteOnce(context, finished, callback);
                    } catch (Throwable t) {
                        try {
                            process.destroy();
                        } catch (Throwable ignore) {}
                        try {
                            outThread.join(300);
                            errThread.join(300);
                        } catch (InterruptedException ignored) {
                            Thread.currentThread().interrupt();
                        }

                        emitLine(lineCallback, "ERROR: " + t.getMessage());
                        postCompleteOnce(context, finished, callback);
                    } finally {
                        try {
                            if (process != null) process.destroy();
                        } catch (Throwable ignore) {}
                        session.close();
                    }
                }, "Magica-Exec").start();
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
                emitLine(lineCallback, "ERROR: service disconnected");
                postCompleteOnce(context, finished, callback);
            }
        };

        session.connection = connection;
        synchronized (SESSIONS) {
            SESSIONS.add(session);
        }
        try {
            Intent intent = new Intent(appContext, MagicaService.class);
            Executor executor = appContext.getMainExecutor();
            boolean ok = appContext.bindIsolatedService(intent, Context.BIND_AUTO_CREATE, "magica", executor, connection);
            if (!ok) {
                emitLine(lineCallback, "ERROR: bindIsolatedService returned false");
                postCompleteOnce(appContext, finished, callback);
                session.close();
            }
        } catch (Throwable t) {
            emitLine(lineCallback, "ERROR: bindIsolatedService failed - " + t.getMessage());
            postCompleteOnce(appContext, finished, callback);
            session.close();
        }
    }

    /** 收掉所有还在跑的远端会话：杀掉隔离进程里那个 uid 0 的 sh，并解绑服务。 */
    public static void stopAllSessions() {
        List<Session> snapshot;
        synchronized (SESSIONS) {
            snapshot = new ArrayList<>(SESSIONS);
            SESSIONS.clear();
        }
        for (Session session : snapshot) session.destroyProcess();
    }

    private static void writeStringChunked(OutputStream os, String text, int chunkSize) throws IOException {
        if (os == null) throw new IllegalArgumentException("OutputStream == null");
        if (text == null) text = "";
        if (chunkSize <= 0) throw new IllegalArgumentException("chunkSize must > 0");
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        int offset = 0;
        while (offset < data.length) {
            int len = Math.min(chunkSize, data.length - offset);
            os.write(data, offset, len);
            offset += len;
        }
    }
    private static void forwardLines(InputStream in, LineCallback lineCallback) {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (lineCallback != null) lineCallback.onLine(line);
            }
        } catch (IOException ignored) {
        }
    }

    private static void safeUnbind(Context context, ServiceConnection conn) {
        try {
            context.unbindService(conn);
        } catch (Throwable ignore) {}
    }

    private static void emitLine(LineCallback lineCallback, String line) {
        if (lineCallback != null) lineCallback.onLine(line);
    }

    private static void postCompleteOnce(Context context, AtomicBoolean finished, CompletionCallback callback) {
        if (!finished.compareAndSet(false, true)) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            callback.onComplete();
        } else {
            context.getMainExecutor().execute(callback::onComplete);
        }
    }
}