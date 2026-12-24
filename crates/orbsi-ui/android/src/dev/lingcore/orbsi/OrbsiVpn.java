package dev.lingcore.orbsi;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.IpPrefix;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

// The blocking acquisition runs on the Rust engine's worker. Consent and
// service lifecycle stay on Android's main thread.
public final class OrbsiVpn extends VpnService {
    private static final String CHANNEL = "tunnel";
    private static final int TUN_MTU = 1280;
    private static int sequence;
    private static Session current;
    private Session owned;
    private ConnectivityManager.NetworkCallback networkCallback;
    private long lastNetworkHandle = -1L;

    public static final int APP_MODE_ALL = 0;
    public static final int APP_MODE_BYPASS = 1;
    public static final int APP_MODE_ONLY = 2;

    // Exact public IPv4 complement routes for pre-API 33 devices (excluding 0/8, 10/8,
    // 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4, 240/4 while covering
    // 198.18.0.0/15 Fake-IP and all public IPv4).
    private static final String[] PRE_API33_PUBLIC_IPV4_ROUTES = {
        "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6",
        "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3", "96.0.0.0/6", "100.0.0.0/10",
        "100.128.0.0/9", "101.0.0.0/8", "102.0.0.0/7", "104.0.0.0/5", "112.0.0.0/5",
        "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8", "128.0.0.0/3", "160.0.0.0/5",
        "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10", "169.192.0.0/11", "169.224.0.0/12",
        "169.240.0.0/13", "169.248.0.0/14", "169.252.0.0/15", "169.255.0.0/16",
        "170.0.0.0/7", "172.0.0.0/12", "172.32.0.0/11", "172.64.0.0/10", "172.128.0.0/9",
        "173.0.0.0/8", "174.0.0.0/7", "176.0.0.0/4", "192.0.0.0/9", "192.128.0.0/11",
        "192.160.0.0/13", "192.169.0.0/16", "192.170.0.0/15", "192.172.0.0/14",
        "192.176.0.0/12", "192.192.0.0/10", "193.0.0.0/8", "194.0.0.0/7", "196.0.0.0/6",
        "200.0.0.0/5", "208.0.0.0/4"
    };

    private static final String[] API33_EXCLUDED_IPV4 = {
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32"
    };

    private static final String[] API33_EXCLUDED_IPV6 = {
        "::1/128", "fe80::/10", "ff00::/8",
        "fd00::/9", "fd80::/10", "fdc0::/11", "fde0::/12",
        "fdf0::/13", "fdf8::/14", "fdfc::/15", "fdff::/16"
    };

    private static native void nativeOnNetworkChanged(Context ctx);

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

    private static void addCidrRoute(Builder b, String cidr) {
        int slash = cidr.indexOf('/');
        if (slash <= 0) return;
        b.addRoute(cidr.substring(0, slash), Integer.parseInt(cidr.substring(slash + 1)));
    }

    private static void excludeCidrRouteApi33(Builder b, String cidr) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return;
        int slash = cidr.indexOf('/');
        if (slash <= 0) return;
        try {
            InetAddress addr = InetAddress.getByName(cidr.substring(0, slash));
            int prefix = Integer.parseInt(cidr.substring(slash + 1));
            b.excludeRoute(new IpPrefix(addr, prefix));
        } catch (Exception ignored) {}
    }

    private void registerUnderlyingNetworkCallback() {
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm == null) return;
        unregisterUnderlyingNetworkCallback();
        lastNetworkHandle = -1L;
        Network initial = cm.getActiveNetwork();
        if (initial != null) {
            NetworkCapabilities caps = cm.getNetworkCapabilities(initial);
            if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                lastNetworkHandle = initial.getNetworkHandle();
                try { setUnderlyingNetworks(new Network[]{ initial }); } catch (Exception ignored) {}
            }
        }
        NetworkRequest req = new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build();
        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            private boolean waitingForReturn;

            @Override public void onAvailable(Network network) {
                try { setUnderlyingNetworks(new Network[]{ network }); } catch (Exception ignored) {}
                long handle = network.getNetworkHandle();
                if (waitingForReturn || (lastNetworkHandle != -1L && lastNetworkHandle != handle)) {
                    notifyRustNetworkChanged();
                }
                waitingForReturn = false;
                lastNetworkHandle = handle;
            }
            @Override public void onLost(Network network) {
                long lostHandle = network.getNetworkHandle();
                if (lastNetworkHandle == lostHandle) {
                    Network fallback = cm.getActiveNetwork();
                    NetworkCapabilities caps = fallback != null ? cm.getNetworkCapabilities(fallback) : null;
                    if (fallback != null && caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                        try { setUnderlyingNetworks(new Network[]{ fallback }); } catch (Exception ignored) {}
                        lastNetworkHandle = fallback.getNetworkHandle();
                        notifyRustNetworkChanged();
                    } else {
                        try { setUnderlyingNetworks(null); } catch (Exception ignored) {}
                        waitingForReturn = true;
                        lastNetworkHandle = -1L;
                    }
                }
            }
        };
        try {
            cm.registerNetworkCallback(req, cb);
            networkCallback = cb;
        } catch (Exception ignored) {}
    }

    private void unregisterUnderlyingNetworkCallback() {
        if (networkCallback == null) return;
        ConnectivityManager cm = getSystemService(ConnectivityManager.class);
        if (cm != null) {
            try { cm.unregisterNetworkCallback(networkCallback); } catch (Exception ignored) {}
        }
        networkCallback = null;
        lastNetworkHandle = -1L;
    }

    private void notifyRustNetworkChanged() {
        try {
            nativeOnNetworkChanged(getApplicationContext());
        } catch (UnsatisfiedLinkError ignored) {}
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
                Builder b = new Builder()
                    .setSession("Orbsi")
                    .setMtu(TUN_MTU)
                    .addAddress("198.18.0.1", 30)
                    .addDnsServer("198.18.0.2");
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    b.setMetered(false);
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    b.addRoute("0.0.0.0", 0);
                    for (String cidr : API33_EXCLUDED_IPV4) {
                        excludeCidrRouteApi33(b, cidr);
                    }
                } else {
                    for (String cidr : PRE_API33_PUBLIC_IPV4_ROUTES) {
                        addCidrRoute(b, cidr);
                    }
                }
                // Always capture IPv6 ::/0 into TUN so dual-stack 5G/Wi-Fi never leaks IPv6 traffic
                // around the VPN when `ipv6=false` (Mihomo drops IPv6 when disabled, routes it when enabled).
                b.addAddress("fdfe:dcba:9876::1", 126).addRoute("::", 0);
                if (owned.ipv6) {
                    b.addDnsServer("fdfe:dcba:9876::2");
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    for (String cidr : API33_EXCLUDED_IPV6) {
                        excludeCidrRouteApi33(b, cidr);
                    }
                }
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
                owned.tunnel = b.establish();
                if (owned.tunnel == null) throw new IOException("系统收回了 VPN 授权");
                registerUnderlyingNetworkCallback();
            } catch (Exception e) { owned.error = e.getMessage() != null ? e.getMessage() : e.toString(); stopSelf(startId); }
            finally { owned.ready.countDown(); }
        }
        return START_NOT_STICKY;
    }

    @Override public void onRevoke() { shutdown(); super.onRevoke(); }
    @Override public void onDestroy() { shutdown(); super.onDestroy(); }
    private void shutdown() {
        unregisterUnderlyingNetworkCallback();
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
