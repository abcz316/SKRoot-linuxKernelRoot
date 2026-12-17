package com.linux.permissionmanager.update;

import android.app.Activity;
import android.text.TextUtils;

import com.linux.permissionmanager.AppConfig;
import com.linux.permissionmanager.AppSettings;
import com.linux.permissionmanager.BuildConfig;
import com.linux.permissionmanager.model.AppUpdateInfo;
import com.linux.permissionmanager.model.SkrModInstalledItem;
import com.linux.permissionmanager.model.SkrModUpdateInfo;
import com.linux.permissionmanager.utils.NetUtils;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.function.Consumer;

public class AppUpdateManager {

    private final Activity activity;

    public AppUpdateManager(Activity activity) {
        this.activity = activity;
    }

    /**
     * 主工程 App：请求更新信息（在子线程下载，回调已切回 UI 线程）
     */
    public void requestAppUpdate(Consumer<AppUpdateInfo> onSuccessUi, Consumer<Exception> onErrorUi) {
        NetUtils.downloadText(AppConfig.APP_UPDATE_JSON_URL, new NetUtils.TextDownloadCallback() {
            @Override
            public void onSuccess(String content) {
                try {
                    AppUpdateInfo updateInfo = parseAppUpdateJson(content, BuildConfig.VERSION_NAME);
                    activity.runOnUiThread(() -> {
                        saveAppUpdateResponseCache(content);
                        if (onSuccessUi != null) onSuccessUi.accept(updateInfo);
                    });
                } catch (Exception e) { onError(e); }
            }
            @Override
            public void onError(Exception e) {
                if (onErrorUi != null) activity.runOnUiThread(() -> onErrorUi.accept(e));
            }
        });
    }

    private AppUpdateInfo parseAppUpdateJson(String jsonStr, String currentVersion) throws JSONException {
        if (jsonStr == null || jsonStr.trim().isEmpty()) return null;
        JSONObject obj = new JSONObject(jsonStr);
        String latestVer    = obj.optString("version", "");
        String downloadUrl  = obj.optString("appUrl", "");
        String changelogUrl = obj.optString("changelog", "");
        if (latestVer.isEmpty() || downloadUrl.isEmpty()) return null;
        boolean hasNew = !latestVer.equals(currentVersion);
        return new AppUpdateInfo(hasNew, latestVer, downloadUrl, changelogUrl);
    }

    public AppUpdateInfo getAppUpdateResponseCache() {
        String jsonStr = AppSettings.getString("app_update_cache", "");
        try {
            return parseAppUpdateJson(jsonStr, BuildConfig.VERSION_NAME);
        } catch (Exception e) {}
        return null;
    }

    private void saveAppUpdateResponseCache(String jsonStr) {
        if (TextUtils.isEmpty(jsonStr)) return;
        AppSettings.setString("app_update_cache", jsonStr);
    }
}
