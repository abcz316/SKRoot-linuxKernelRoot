package com.linux.permissionmanager.fragment;

import static com.linux.permissionmanager.AppConfig.HOTLOAD_SHELL_PATH;

import android.app.Activity;
import android.app.Dialog;
import android.content.pm.ApplicationInfo;
import android.content.res.Resources;
import android.graphics.drawable.Drawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Message;
import android.text.TextUtils;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.linux.permissionmanager.AppConfig;
import com.linux.permissionmanager.AppSettings;
import com.linux.permissionmanager.BuildConfig;
import com.linux.permissionmanager.R;
import com.linux.permissionmanager.bridge.NativeBridge;
import com.linux.permissionmanager.helper.GenerateFakeAppDlg;
import com.linux.permissionmanager.localadb.LocalAdbHelper;
import com.linux.permissionmanager.model.GenerateFakeAppConfig;
import com.linux.permissionmanager.model.HotloadMethod;
import com.linux.permissionmanager.repack.ApkGenerator;
import com.linux.permissionmanager.utils.AppInstallUtils;
import com.linux.permissionmanager.utils.AppLaunchUtils;
import com.linux.permissionmanager.utils.IconResourceUtils;
import com.linux.permissionmanager.utils.ApkInstallUtils;
import com.linux.permissionmanager.utils.ClipboardUtils;
import com.linux.permissionmanager.utils.DialogUtils;
import com.linux.permissionmanager.utils.FileUtils;
import com.linux.permissionmanager.utils.ShellUtils;

import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;

public class HomeFragment extends Fragment implements View.OnClickListener {
    private Activity mActivity;
    private String mRootKey = "";
    private boolean mIsHotload = false;
    private HotloadMethod mHotloadMethod = HotloadMethod.NONE;
    private String lastInputCmd = "id";
    private String lastInputRootExecPath = "";
    private GenerateFakeAppDlg mGenFakeAppDlg;

    private TextView tvSelinuxStatus;
    private TextView tvSeccompStatus;
    private TextView tvAdbStatus;
    private TextView tvOneplusBypassStatus;
    private EditText mConsoleEdit;
    public HomeFragment(Activity activity, String rootKey, boolean isHotload, HotloadMethod hotloadMethod) {
        mActivity = activity;
        mRootKey = rootKey;
        mIsHotload = isHotload;
        mHotloadMethod = hotloadMethod;
        mGenFakeAppDlg = new GenerateFakeAppDlg(mActivity);
    }
    @Nullable
    @Override
    public View onCreateView(@NonNull LayoutInflater inflater, @Nullable ViewGroup container, @Nullable Bundle savedInstanceState) {
        return inflater.inflate(R.layout.fragment_home, container, false);
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        lastInputCmd = AppSettings.getString("lastInputCmd", lastInputCmd);
        lastInputRootExecPath = AppSettings.getString("lastInputRootExecPath", lastInputRootExecPath);

        Button install_skroot_env_btn = view.findViewById(R.id.install_skroot_env_btn);
        Button uninstall_skroot_env_btn = view.findViewById(R.id.uninstall_skroot_env_btn);
        Button test_root_btn = view.findViewById(R.id.test_root_btn);
        Button run_root_cmd_btn = view.findViewById(R.id.run_root_cmd_btn);
        Button generate_fake_app_btn = view.findViewById(R.id.generate_fake_app_btn);
        Button implant_app_btn_btn = view.findViewById(R.id.implant_app_btn);
        Button copy_info_btn = view.findViewById(R.id.copy_info_btn);
        Button clean_info_btn = view.findViewById(R.id.clean_info_btn);
        tvSelinuxStatus = view.findViewById(R.id.tv_selinux_status);
        tvSeccompStatus = view.findViewById(R.id.tv_seccomp_status);
        tvAdbStatus = view.findViewById(R.id.tv_adb_status);
        tvOneplusBypassStatus =view. findViewById(R.id.tv_oneplus_bypass_status);
        mConsoleEdit = view.findViewById(R.id.console_edit);

        install_skroot_env_btn.setOnClickListener(this);
        uninstall_skroot_env_btn.setOnClickListener(this);
        test_root_btn.setOnClickListener(this);
        run_root_cmd_btn.setOnClickListener(this);
        generate_fake_app_btn.setOnClickListener(this);
        implant_app_btn_btn.setOnClickListener(this);
        copy_info_btn.setOnClickListener(this);
        clean_info_btn.setOnClickListener(this);
        showSkrootStatus();
        showSystemStatus();
    }

    @Override
    public void onClick(View v) {
        switch (v.getId()) {
            case R.id.install_skroot_env_btn:
                onClickInstallSkrootEnvBtn();
                break;
            case R.id.uninstall_skroot_env_btn:
                onClickUninstallSkrootEnvBtn();
                break;
            case R.id.test_root_btn:
                appendConsoleMsg(NativeBridge.testRoot(mRootKey));
                break;
            case R.id.run_root_cmd_btn:
                showInputRootCmdDlg();
                break;
            case R.id.generate_fake_app_btn:
                onClickGenerateFakeAppBtn();
                break;
            case R.id.implant_app_btn:
                break;
            case R.id.copy_info_btn:
                copyConsoleMsg();
                break;
            case R.id.clean_info_btn:
                cleanConsoleMsg();
                break;
            default:
                break;
        }
    }

    private boolean isSkrootChannelOK(String rootKey) { return NativeBridge.testSkrootBasics(rootKey, "Channel").contains("OK"); }

    private void onClickGenerateFakeAppBtn() {
        String curState = NativeBridge.getSkrootEnvState(mRootKey);
        if (curState != null && curState.contains("Running")) {
            mGenFakeAppDlg.showGenerateFakeAppDlg(this::installMyselfApk);
        } else {
            DialogUtils.showMsgDlg(mActivity, "提示", "SKRoot环境未运行，请先安装并启动SKRoot环境", null);
        }
    }

    private void showSkrootStatus() {
        String curState = NativeBridge.getSkrootEnvState(mRootKey);
        String installedVer = NativeBridge.getInstalledSkrootEnvVersion(mRootKey);
        String sdkVer = NativeBridge.getSdkVersion();
        boolean isFault = false;
        if(curState.indexOf("NotInstalled") != -1) {
            appendConsoleMsg("SKRoot环境未安装！"); isFault = true;
        } else if(curState.indexOf("Fault") != -1) {
            appendConsoleMsg("SKRoot环境出现故障，核心版本：" + installedVer); isFault = true;
        } else if(curState.indexOf("Running") != -1) {
            if (sdkVer.equals(installedVer)) {
                appendConsoleMsg("【安全提示】目前正在众测中，请认准官方渠道。请勿使用非官方修补文件，隐蔽性无法保证，请慎用，以免造成损失。官方Q群：582990929");
                appendConsoleMsg("SKRoot环境运行中，核心版本：" + installedVer);
            } else {
                appendConsoleMsg("SKRoot环境运行中，核心版本：" + installedVer + "，版本太低，请升级！");
                appendConsoleMsg("升级方式：请重新安装 SKRoot 环境。");
            }
        }
        if(mIsHotload && isFault) {
            appendConsoleMsg(isSkrootChannelOK(mRootKey) ? "当前为热启动模式，请立即安装SKRoot环境。" : "当前为热启动模式，正在等待热启动补丁响应，请稍候…");
        }
    }
    private void showSystemStatus() {
        try {
            String json = NativeBridge.getSystemStatusJson();
            JSONObject obj = new JSONObject(json);
            int selinux = obj.optInt("selinux", -1);
            int seccomp = obj.optInt("seccomp", -1);
            boolean adb = obj.optBoolean("adb", false);
            // SELinux
            if (selinux == 0) setStatusText(tvSelinuxStatus, "SELinux: 宽容模式", false);
            else setStatusText(tvSelinuxStatus, "SELinux: 严格模式", true);
            // Seccomp
            // 0 = disabled, 1 = strict, 2 = filter
            if (seccomp == 2) setStatusText(tvSeccompStatus, "Seccomp: 过滤模式", true);
            else if (seccomp == 1) setStatusText(tvSeccompStatus, "Seccomp: 严格模式", false);
            else if (seccomp == 0) setStatusText(tvSeccompStatus, "Seccomp: 未开启", false);
            else setStatusText(tvSeccompStatus, "Seccomp: 未知", false);
            // ADB
            if (adb) setStatusText(tvAdbStatus, "Adb: 已开启", false);
            else setStatusText(tvAdbStatus, "Adb: 未开启", true);
            if (selinux != 0 && NativeBridge.oneplusBypassIsWorkNormal(mRootKey)) tvOneplusBypassStatus.setVisibility(View.VISIBLE);
        } catch (Throwable e) {
            e.printStackTrace();
        }
    }

    private void setStatusText(TextView textView, String label, boolean ok) {
        if (ok) {
            textView.setText("✅ " + label);
            textView.setTextColor(ContextCompat.getColor(mActivity, R.color.green));
        } else {
            textView.setText("❌ " + label);
            textView.setTextColor(ContextCompat.getColor(mActivity, R.color.red));
        }
    }

    private void showInputRootCmdDlg() {
        Handler inputCallback = new Handler() {
            @Override
            public void handleMessage(@NonNull Message msg) {
                String text = (String)msg.obj;
                lastInputCmd = text;
                AppSettings.setString("lastInputCmd", lastInputCmd);
                appendConsoleMsg(text + "\n" + NativeBridge.runRootCmd(mRootKey, text));
                super.handleMessage(msg);
            }
        };
        DialogUtils.showInputDlg(mActivity, lastInputCmd, "请输入ROOT命令", null, inputCallback, null);
    }

    private void onClickInstallSkrootEnvBtn() {
        String err = NativeBridge.installSkrootEnv(mRootKey, mIsHotload ? "HotLoad" : "Boot", mHotloadMethod.getConfigValue());
        appendConsoleMsg(err);
        if(mIsHotload && err.indexOf("OK") != -1) {
            NativeBridge.runRootCmd(mRootKey, "rm -f " + HOTLOAD_SHELL_PATH);
            NativeBridge.runRootCmd(mRootKey, "pm uninstall " + AppConfig.ZYGOTE_PRELOAD_TOOLS_PACKAGE);
        }
        // 安装完成后需要提示软重启的热启动方式
        if (EnumSet.of(HotloadMethod.CVE_2026_43499, HotloadMethod.CVE_2026_43284, HotloadMethod.CVE_2026_98260, HotloadMethod.CVE_2026_99491, HotloadMethod.CVE_2026_145930).contains(mHotloadMethod)) {
            LocalAdbHelper.stopPairing(mActivity);
            ShellUtils.stopAllSessions();
            DialogUtils.showCustomDialog(mActivity, "确认", "请问要软重启吗？\n\n提示：当前环境已安装完成！模块也已激活。一般不需要软重启，当使用特殊模块（如改机型）才需要进行软重启。",null,
            "不需要", (dialog, which) -> {
                    dialog.dismiss();
                    appendConsoleMsg("启动中，请稍后");
                    new Handler(Looper.getMainLooper()).postDelayed(() -> {
                        showSkrootStatus();
                        showSystemStatus();
                    }, 2000);
                }, "软重启", (dialog, which) -> {
                    dialog.dismiss();
                    NativeBridge.restartZygote64(mRootKey);
                }
            );
        }
    }

   private void onClickUninstallSkrootEnvBtn() {
       DialogUtils.showCustomDialog(mActivity,"确认","确定要卸载SKRoot环境吗？这会同时清空 su 授权列表和删除已安装的模块",null,
               "确定", (dialog, which) -> {
                   dialog.dismiss();
                   appendConsoleMsg(NativeBridge.uninstallSkrootEnv(mRootKey));
               },"取消", (dialog, which) -> dialog.dismiss()
       );
   }

    private void appendConsoleMsg(String msg) {
        StringBuffer txt = new StringBuffer();
        txt.append(mConsoleEdit.getText().toString());
        if (txt.length() != 0) txt.append("\n");
        txt.append(msg);
        txt.append("\n");
        mConsoleEdit.setText(txt.toString());
        mConsoleEdit.setSelection(txt.length());
    }

    private void copyConsoleMsg() {
        ClipboardUtils.copyText(mActivity, mConsoleEdit.getText().toString());
        Toast.makeText(mActivity, "复制成功", Toast.LENGTH_SHORT).show();
    }

    private void cleanConsoleMsg() {
        mConsoleEdit.setText("");
    }

    public File cloneSelfApk(GenerateFakeAppConfig config) throws Exception {
        ApplicationInfo ai = mActivity.getApplicationInfo();
        if (ai.splitSourceDirs != null && ai.splitSourceDirs.length > 0) throw new IOException("当前 App 使用 Split APK 安装，只有 base.apk 不完整，此示例不支持");
        File sourceApk = new File(ai.sourceDir);
        File outputDir = new File(mActivity.getFilesDir(), "generated-apks");
        FileUtils.clearDirectory(outputDir);
        ApkGenerator.GenerateOptions options = new ApkGenerator.GenerateOptions();
        options.sourceApk = sourceApk;
        options.newPackageName = config.pkgName;
        options.newAppName = config.appName;
        // DEX 中的类定义与 Manifest 中的 android:name 会同步修改
        options.classRenames = Arrays.asList(
                new ApkGenerator.ClassRename(AppLaunchUtils.getLauncherActivityName(mActivity), config.launchActivity),
                new ApkGenerator.ClassRename(AppConfig.ENTRY_ADB_PAIRING_SERVICE_NAME, config.serviceName));
        JSONObject json = new JSONObject();
        json.put("entryAdbPairingServiceName", config.serviceName);
        Map<String, byte[]> replacements = new LinkedHashMap<>();
        replacements.put("lib/arm64-v8a/libconfigjson.so", json.toString().getBytes(StandardCharsets.UTF_8));
        options.soReplacements = replacements;
        Resources res = mActivity.getResources();
        options.removeAppIcon = config.removeIcon;
        if(!config.removeIcon) {
            options.iconPaths = new ApkGenerator.IconPaths(
                IconResourceUtils.getResourcePath(res, R.drawable.dynamic_icon_legacy),
                IconResourceUtils.getResourcePath(res, R.drawable.dynamic_icon_foreground),
                IconResourceUtils.getResourcePath(res, R.drawable.dynamic_icon_background)
            );
            options.customIcon = config.iconDrawable;
        }
        if (!TextUtils.isEmpty(config.versionName)) options.newVersionName = config.versionName;
        if (config.versionCode > 0) options.newVersionCode = (int) config.versionCode;
        options.certInfo = config.certInfo;
        if (config.fakeSize != null && config.fakeSize > sourceApk.length()) options.targetApkSize = config.fakeSize;
        options.outputApk = new File(outputDir, "self-clone"+ System.nanoTime() +".apk");
        return ApkGenerator.generate(mActivity, options);
    }

    private void installMyselfApk(GenerateFakeAppConfig config, Runnable dismissConfigDialog) {
        if (AppInstallUtils.isAppInstalled(mActivity, config.pkgName) && AppInstallUtils.isSystemApp(mActivity, config.pkgName)) {
            dismissConfigDialog.run();
            DialogUtils.showMsgDlg(mActivity, "提示", "系统应用已存在，无法安装。", null);
            return;
        }
        Dialog loadingDialog = DialogUtils.showLoadingDialog(mActivity, "正在生成APK，请稍候…");
        new Thread(() -> {
            try {
                File apk = cloneSelfApk(config);
                mActivity.runOnUiThread(() -> onFakeApkGenerated(config.pkgName, config.launchActivity, apk, dismissConfigDialog));
            } catch (Exception e) {
                mActivity.runOnUiThread(() -> DialogUtils.showMsgDlg(mActivity, "生成失败", "生成失败：" + e.getMessage(), null));
            } finally {
                mActivity.runOnUiThread(() -> DialogUtils.dismissDialog(loadingDialog));
            }
        }, "apk-generate-worker").start();
    }

    private void onFakeApkGenerated(String pkgName, String launchActivity, File apk, Runnable dismissConfigDialog) {
        String installer = mActivity.getPackageManager().getInstallerPackageName(pkgName);
        if (TextUtils.isEmpty(installer)) installer = "com.android.vending";
        String result = NativeBridge.runRootCmd(mRootKey, "pm uninstall " + pkgName + " ; pm install -i \"" + installer + "\"" + (BuildConfig.DEBUG ? " -t" : "") + " " + apk.getAbsolutePath() + " && echo \"INSTALL_SUCCESS\" && am start -n " + pkgName + "/" + launchActivity);
        if (result != null && result.contains("INSTALL_SUCCESS")) {
            dismissConfigDialog.run();
            DialogUtils.showMsgDlg(mActivity, "提示", "安装成功", null);
        } else {
            DialogUtils.showMsgDlg(mActivity, "提示", "安装失败：" + result, null);
        }
    }
}