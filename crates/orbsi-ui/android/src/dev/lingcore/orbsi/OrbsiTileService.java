package dev.lingcore.orbsi;

import android.app.PendingIntent;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

// Quick Settings tile that toggles Orbsi's VPN directly without forcing the UI open.
// When setup or first-time VPN consent is needed, launches the relevant Activity from
// onClick() so Android 10+ background activity launch restrictions are respected.
public final class OrbsiTileService extends TileService {
    public static final int STATE_DISCONNECTED = 0;
    public static final int STATE_CONNECTING = 1;
    public static final int STATE_CONNECTED = 2;
    public static final int STATE_UNAVAILABLE = 3;

    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static volatile boolean nativeLoaded;
    private static volatile OrbsiTileService activeTile;
    private static volatile int cachedState = STATE_DISCONNECTED;
    private static volatile String cachedSubtitle = "";

    private static synchronized boolean ensureNative() {
        if (nativeLoaded) return true;
        try {
            System.loadLibrary("nsh");
            nativeLoaded = true;
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static native int nativeQueryState(Context ctx);
    private static native String nativeQuerySubtitle(Context ctx);
    private static native void nativeConnect(Context ctx);
    private static native void nativeDisconnect(Context ctx);

    static int resolveIconRes(Context ctx) {
        int id = ctx.getResources().getIdentifier("ic_orbsi_tile", "drawable", ctx.getPackageName());
        return id != 0 ? id : android.R.drawable.ic_lock_lock;
    }

    public static void syncState(Context ctx, int state, String subtitle) {
        cachedState = state;
        cachedSubtitle = subtitle != null ? subtitle : "";
        MAIN.post(() -> {
            OrbsiTileService tile = activeTile;
            if (tile != null) tile.applyState(state, cachedSubtitle);
        });
        if (ctx != null) {
            try {
                Context app = ctx.getApplicationContext();
                if (app != null) {
                    requestListeningState(app, new ComponentName(app, OrbsiTileService.class));
                }
            } catch (Throwable ignored) {}
        }
    }

    static void onVpnPermissionResult(Context ctx, boolean granted) {
        Context app = ctx.getApplicationContext();
        if (!granted) {
            syncState(app, STATE_DISCONNECTED, "");
            return;
        }
        syncState(app, STATE_CONNECTING, "连接中…");
        if (ensureNative()) {
            try {
                nativeConnect(app);
            } catch (Throwable ignored) {
                syncState(app, STATE_DISCONNECTED, "");
            }
        }
    }

    @Override
    public void onStartListening() {
        super.onStartListening();
        activeTile = this;
        refreshFromNative();
    }

    @Override
    public void onStopListening() {
        if (activeTile == this) activeTile = null;
        super.onStopListening();
    }

    @Override
    public void onClick() {
        super.onClick();
        if (isLocked()) {
            unlockAndRun(this::handleClick);
        } else {
            handleClick();
        }
    }

    private void refreshFromNative() {
        int state = cachedState;
        String subtitle = cachedSubtitle;
        if (ensureNative()) {
            try {
                state = nativeQueryState(getApplicationContext());
                String sub = nativeQuerySubtitle(getApplicationContext());
                subtitle = sub != null ? sub : "";
                cachedState = state;
                cachedSubtitle = subtitle;
            } catch (Throwable ignored) {}
        }
        applyState(state, subtitle);
    }

    private void handleClick() {
        if (!ensureNative()) {
            openApp();
            return;
        }
        int state;
        try {
            state = nativeQueryState(getApplicationContext());
        } catch (Throwable ignored) {
            openApp();
            return;
        }
        if (state == STATE_CONNECTED || state == STATE_CONNECTING) {
            applyState(STATE_DISCONNECTED, "正在断开…");
            try {
                nativeDisconnect(getApplicationContext());
            } catch (Throwable ignored) {
                refreshFromNative();
            }
            return;
        }
        if (state == STATE_UNAVAILABLE) {
            openApp();
            return;
        }
        if (VpnService.prepare(this) != null) {
            Intent consent = new Intent(this, VpnPermission.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra("from_tile", true);
            launchActivity(consent);
            return;
        }
        applyState(STATE_CONNECTING, "连接中…");
        try {
            nativeConnect(getApplicationContext());
        } catch (Throwable ignored) {
            openApp();
        }
    }

    private void openApp() {
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        if (launch != null) {
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            launchActivity(launch);
        }
    }

    @SuppressWarnings("deprecation")
    private void launchActivity(Intent intent) {
        if (Build.VERSION.SDK_INT >= 34) {
            PendingIntent pending = PendingIntent.getActivity(
                this,
                1001,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
            );
            startActivityAndCollapse(pending);
        } else {
            startActivityAndCollapse(intent);
        }
    }

    private void applyState(int state, String subtitle) {
        Tile tile = getQsTile();
        if (tile == null) return;
        tile.setIcon(Icon.createWithResource(this, resolveIconRes(this)));
        tile.setLabel("Orbsi");
        switch (state) {
            case STATE_CONNECTED:
                tile.setState(Tile.STATE_ACTIVE);
                setSubtitle(tile, subtitle.isEmpty() ? "已连接" : subtitle);
                break;
            case STATE_CONNECTING:
                tile.setState(Tile.STATE_ACTIVE);
                setSubtitle(tile, subtitle.isEmpty() ? "连接中…" : subtitle);
                break;
            case STATE_UNAVAILABLE:
                // Keep tappable so the user can jump straight into Orbsi to import a subscription.
                tile.setState(Tile.STATE_INACTIVE);
                setSubtitle(tile, "请先导入订阅");
                break;
            default:
                tile.setState(Tile.STATE_INACTIVE);
                setSubtitle(tile, subtitle.isEmpty() ? "未连接" : subtitle);
                break;
        }
        tile.updateTile();
    }

    private static void setSubtitle(Tile tile, String subtitle) {
        if (Build.VERSION.SDK_INT >= 29) {
            tile.setSubtitle(subtitle);
        }
    }
}
