package org.telegram.vpnbypass;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.PowerManager;
import android.provider.Settings;

import org.telegram.vpnbypass.core.util.SafeLogger;

import java.util.Locale;

/**
 * Helper for detecting aggressive OEM background process killers (Huawei PowerGenie /
 * EMUI / HarmonyOS) or failed cloud-push states and guiding the user to exempt Telegram
 * from battery optimization.
 */
public final class HuaweiPowerGenieHelper {

    private static final String TAG = "HuaweiPowerGenieHelper";

    private HuaweiPowerGenieHelper() {
    }

    public static boolean isHuaweiOrHonorDevice() {
        String manufacturer = Build.MANUFACTURER != null ? Build.MANUFACTURER.toLowerCase(Locale.ROOT) : "";
        String brand = Build.BRAND != null ? Build.BRAND.toLowerCase(Locale.ROOT) : "";
        return manufacturer.contains("huawei")
                || manufacturer.contains("honor")
                || brand.contains("huawei")
                || brand.contains("honor");
    }

    public static boolean isIgnoringBatteryOptimizations(Context context) {
        if (context == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            return true;
        }
        try {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            return pm == null || pm.isIgnoringBatteryOptimizations(context.getPackageName());
        } catch (Throwable t) {
            SafeLogger.warn(TAG, "Unable to query battery optimization exemption state");
            return true;
        }
    }

    public static boolean needsBatteryExemption(Context context, boolean pushFailed) {
        if (context == null || isIgnoringBatteryOptimizations(context)) {
            return false;
        }
        return isHuaweiOrHonorDevice() || pushFailed;
    }

    public static boolean requestBackgroundExemption(Context context) {
        if (context == null) {
            return false;
        }
        PackageManager pm = context.getPackageManager();
        if (isHuaweiOrHonorDevice()) {
            Intent[] huaweiIntents = new Intent[]{
                    new Intent().setComponent(new ComponentName(
                            "com.huawei.systemmanager",
                            "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"
                    )),
                    new Intent().setComponent(new ComponentName(
                            "com.huawei.systemmanager",
                            "com.huawei.systemmanager.appcontrol.activity.StartupAppControlActivity"
                    )),
                    new Intent().setComponent(new ComponentName(
                            "com.huawei.systemmanager",
                            "com.huawei.systemmanager.optimize.process.ProtectActivity"
                    ))
            };
            for (Intent candidate : huaweiIntents) {
                if (tryStartActivity(context, pm, candidate)) {
                    return true;
                }
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            Intent batterySettings = new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS);
            if (tryStartActivity(context, pm, batterySettings)) {
                return true;
            }
        }

        Intent appDetails = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        appDetails.setData(android.net.Uri.fromParts("package", context.getPackageName(), null));
        return tryStartActivity(context, pm, appDetails);
    }

    private static boolean tryStartActivity(Context context, PackageManager pm, Intent intent) {
        try {
            if (pm != null && intent.resolveActivity(pm) == null) {
                return false;
            }
            if (!(context instanceof Activity)) {
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            }
            context.startActivity(intent);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }
}
