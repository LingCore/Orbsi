package dev.lingcore.orbsi;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

// The blocking acquisition runs on the Rust engine's worker. Consent and
// service lifecycle stay on Android's main thread.
public final class OrbsiVpn extends VpnService {
    private static final String CHANNEL = "tunnel";
    private static int sequence;
    private static Session current;
    private Session owned;

    public static final int APP_MODE_ALL = 0;
    public static final int APP_MODE_BYPASS = 1;
    public static final int APP_MODE_ONLY = 2;

    private static final class Session {
        final int id;
        final boolean ipv6;
        final int appMode;
        final String[] appPackages;
        final CountDownLatch ready = new CountDownLatch(1);
        ParcelFileDescriptor tunnel;
        String error;
        Session(int id, boolean ipv6, int appMode, String[] appPackages) {
            this.id = id;
            this.ipv6 = ipv6;
            this.appMode = appMode;
            this.appPackages = appPackages;
        }
    }

    public static void finishActivity(Context ctx) {
        android.app.ActivityManager manager = ctx.getSystemService(android.app.ActivityManager.class);
        for (android.app.ActivityManager.AppTask task : manager.getAppTasks()) task.finishAndRemoveTask();
    }

    public static long acquire(Context context, boolean ipv6, int appMode, String packagesCsv) throws Exception {
        String[] packages = (packagesCsv == null || packagesCsv.isEmpty())
            ? new String[0]
            : packagesCsv.split("\n");
        Session session;
        synchronized (OrbsiVpn.class) {
            if (current != null) throw new IOException("已有 VPN 连接正在启动");
            session = current = new Session(++sequence, ipv6, appMode, packages);
        }
        try {
            if (prepare(context) != null) {
                context.startActivity(new Intent(context, VpnPermission.class)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK).putExtra("session", session.id));
            } else authorized(context, session.id, true);
            if (!session.ready.await(90, TimeUnit.SECONDS)) throw new IOException("等待系统 VPN 授权超时");
            synchronized (OrbsiVpn.class) {
                if (session.error != null) throw new IOException(session.error);
                if (current != session || session.tunnel == null) throw new IOException("VPN 已关闭");
                int fd = ParcelFileDescriptor.dup(session.tunnel.getFileDescriptor()).detachFd();
                return ((long)session.id << 32) | (fd & 0xffffffffL);
            }
        } catch (Exception error) {
            release(context, session.id);
            throw error;
        }
    }

    static synchronized void authorized(Context ctx, int id, boolean granted) {
        if (current == null || id != current.id) return;
        try {
            if (!granted) throw new IOException("系统 VPN 授权已取消");
            ctx.startForegroundService(new Intent(ctx, OrbsiVpn.class).putExtra("session", id));
        } catch (Exception e) {
            current.error = e.getMessage();
            current.ready.countDown();
        }
    }

    public static synchronized void awaitRevocation(int id) throws InterruptedException {
        while (current != null && current.id == id && current.tunnel != null) {
            OrbsiVpn.class.wait();
        }
    }

    public static synchronized void release(Context ctx, int id) {
        if (current != null && current.id == id) {
            close(current);
            current = null;
            ctx.stopService(new Intent(ctx, OrbsiVpn.class));
        }
    }

    private static void close(Session session) {
        if (session.tunnel != null) {
            try { session.tunnel.close(); } catch (IOException ignored) {}
            session.tunnel = null;
        }
        session.ready.countDown();
        OrbsiVpn.class.notifyAll();
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW));
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        Notification.Builder notice = new Notification.Builder(this, CHANNEL)
            .setSmallIcon(OrbsiTileService.resolveIconRes(this)).setContentTitle("Orbsi").setContentText("VPN 服务运行中").setOngoing(true);
        if (launch != null) notice.setContentIntent(PendingIntent.getActivity(this, 0, launch, PendingIntent.FLAG_IMMUTABLE));
        startForeground(1, notice.build());
        synchronized (OrbsiVpn.class) {
            int id = intent == null ? 0 : intent.getIntExtra("session", 0);
            if (current == null || current.id != id) { stopSelf(startId); return START_NOT_STICKY; }
            owned = current;
            try {
                Builder b = new Builder().setSession("Orbsi").setMtu(1500)
                    .addAddress("198.18.0.1", 30).addRoute("0.0.0.0", 0).addDnsServer("198.18.0.2");
                String selfPkg = getPackageName();
                if (owned.appMode == APP_MODE_ONLY) {
                    int allowed = 0;
                    for (String pkg : owned.appPackages) {
                        if (pkg == null) continue;
                        pkg = pkg.trim();
                        if (pkg.isEmpty() || selfPkg.equals(pkg)) continue;
                        try {
                            b.addAllowedApplication(pkg);
                            allowed++;
                        } catch (Exception ignored) {}
                    }
                    if (allowed == 0) {
                        throw new IOException("所选代理应用均未安装或列表为空，请检查分应用代理设置");
                    }
                } else {
                    b.addDisallowedApplication(selfPkg);
                    if (owned.appMode == APP_MODE_BYPASS) {
                        for (String pkg : owned.appPackages) {
                            if (pkg == null) continue;
                            pkg = pkg.trim();
                            if (pkg.isEmpty() || selfPkg.equals(pkg)) continue;
                            try {
                                b.addDisallowedApplication(pkg);
                            } catch (Exception ignored) {}
                        }
                    }
                }
                if (owned.ipv6) b.addAddress("fdfe:dcba:9876::1", 126).addRoute("::", 0);
                owned.tunnel = b.establish();
                if (owned.tunnel == null) throw new IOException("系统收回了 VPN 授权");
            } catch (Exception e) { owned.error = e.getMessage() != null ? e.getMessage() : e.toString(); stopSelf(startId); }
            finally { owned.ready.countDown(); }
        }
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() { shutdown(); super.onRevoke(); }
    @Override public void onDestroy() { shutdown(); super.onDestroy(); }
    private void shutdown() {
        boolean revokedActive;
        synchronized (OrbsiVpn.class) {
            revokedActive = owned != null && current == owned;
            if (owned != null) close(owned);
            if (current == owned) current = null;
            owned = null;
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        if (revokedActive) {
            OrbsiTileService.syncState(this, OrbsiTileService.STATE_DISCONNECTED, "");
        }
    }
}
