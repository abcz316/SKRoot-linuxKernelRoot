package com.linux.permissionmanager.localadb;

import android.util.Log;

import java.io.File;

final class AdbKeyStore {

    private static final String TAG = "LocalAdb";
    private static final String USER_KEY_NAME = "adbkey";

    private final File adbHome;
    private final File androidUserHome;

    AdbKeyStore(File adbHome, File androidUserHome) {
        this.adbHome = adbHome;
        this.androidUserHome = androidUserHome;
    }

    /** 文件存在不代表可用：写坏的 adbkey 只能 wipe 后重建。 */
    boolean hasKey() {
        return new File(androidUserHome, USER_KEY_NAME).isFile();
    }

    void wipe() {
        Log.i(TAG, "reset adb home state: " + adbHome.getAbsolutePath());
        File[] children = adbHome.listFiles();
        if (children != null) {
            for (File child : children) {
                deleteTree(child);
            }
        }
        androidUserHome.mkdirs();
    }

    private static void deleteTree(File file) {
        if (file == null) return;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) deleteTree(child);
        }
        try {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        } catch (Exception ignored) {}
    }
}
