package dev.lingcore.orbsi;

import android.Manifest;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import java.util.List;

// Enumerates installed networked applications for per-app VPN split tunneling.
// Returns tab-separated lines: `<packageName>\t<isSystem:0|1>\t<label>\n`.
public final class OrbsiApps {
    private OrbsiApps() {}

    public static String listInstalledApps(Context context) {
        if (context == null) return "";
        PackageManager pm = context.getPackageManager();
        if (pm == null) return "";
        String selfPkg = context.getPackageName();
        List<ApplicationInfo> installed;
        try {
            installed = pm.getInstalledApplications(0);
        } catch (Throwable ignored) {
            return "";
        }
        StringBuilder out = new StringBuilder(installed.size() * 48);
        for (ApplicationInfo ai : installed) {
            if (ai == null || ai.packageName == null || ai.packageName.isEmpty()) continue;
            if (ai.packageName.equals(selfPkg)) continue;
            // Only apps with INTERNET permission can ever open network connections;
            // skipping overlay/resource/navbar packages keeps the picker clean.
            if (pm.checkPermission(Manifest.permission.INTERNET, ai.packageName)
                != PackageManager.PERMISSION_GRANTED) {
                continue;
            }
            boolean isSystem = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            String label;
            try {
                CharSequence raw = pm.getApplicationLabel(ai);
                label = raw != null ? raw.toString() : ai.packageName;
            } catch (Throwable ignored) {
                label = ai.packageName;
            }
            label = label.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ').trim();
            if (label.isEmpty()) label = ai.packageName;
            out.append(ai.packageName)
                .append('\t')
                .append(isSystem ? '1' : '0')
                .append('\t')
                .append(label)
                .append('\n');
        }
        return out.toString();
    }
}
