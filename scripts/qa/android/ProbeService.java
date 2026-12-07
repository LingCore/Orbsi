package dev.orbsi.netprobe;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/** Separate test-only app. Its sockets never share the shell or VPN UID. */
public final class ProbeService extends Service {
    private final AtomicBoolean running = new AtomicBoolean();
    private volatile Process child, mihomo, xray;

    private void stopChildren() {
        for (Process p : new Process[]{child, mihomo, xray}) {
            if (p != null) p.destroy();
        }
    }

    private Process startCore(String name, String... args) throws IOException {
        File dir = getFilesDir();
        String[] cmd = new String[args.length + 1];
        cmd[0] = getApplicationInfo().nativeLibraryDir + "/lib" + name + ".so";
        System.arraycopy(args, 0, cmd, 1, args.length);
        ProcessBuilder builder = new ProcessBuilder(cmd).directory(dir)
                .redirectErrorStream(true).redirectOutput(new File(dir, name + ".log"));
        builder.environment().put("HOME", dir.getAbsolutePath());
        builder.environment().put("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts");
        return builder.start();
    }

    @Override public IBinder onBind(Intent intent) { return null; }

    private static String ipv4(String name) throws IOException {
        for (InetAddress address : InetAddress.getAllByName(name)) {
            if (address instanceof Inet4Address) return address.getHostAddress();
        }
        throw new IOException("Missing IPv4 address");
    }

    private ProcessBuilder command(Intent request) throws IOException {
        String duration = Integer.toString(Math.max(1, Math.min(3600, request.getIntExtra("seconds", 180))));
        String bin = getApplicationInfo().nativeLibraryDir;
        if (request.hasExtra("pair_start")) {
            boolean duel = request.getBooleanExtra("duel", false);
            if (duel) {
                String dir = getFilesDir().getAbsolutePath();
                mihomo = startCore("mihomo", "-d", dir, "-f", dir + "/m.yaml");
                xray = startCore("xray", "run", "-c", dir + "/x.json");
            }
            ProcessBuilder paired = new ProcessBuilder(bin + "/libstream.so", duel ? "duel" : "pair",
                    Long.toString(request.getLongExtra("pair_start", 0)),
                    Integer.toString(request.getIntExtra("rounds", 0)),
                    new File(getFilesDir(), "sample.csv").getPath(), request.getStringExtra("target"));
            paired.environment().put("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts");
            return paired;
        }
        if (!request.getBooleanExtra("real", false)) {
            return new ProcessBuilder(bin + "/libfixture.so", "client", duration,
                    new File(getFilesDir(), "progress").getPath());
        }
        // Use Android's resolver so the guest VPN is used for DNS as well.
        ProcessBuilder stream = new ProcessBuilder(bin + "/libstream.so", "run", duration,
                new File(getFilesDir(), "sample.csv").getPath(),
                ipv4("speed.cloudflare.com"), ipv4("www.gstatic.com"));
        stream.environment().put("SSL_CERT_DIR", "/apex/com.android.conscrypt/cacerts");
        return stream;
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null || !running.compareAndSet(false, true)) return START_NOT_STICKY;
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.createNotificationChannel(new NotificationChannel("qa", "Network test", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, "qa")
                .setSmallIcon(android.R.drawable.stat_sys_download)
                .setContentTitle("Orbsi QA").setContentText("Checking network continuity").build());
        for (String name : new String[]{"exit", "progress", "sample.csv", "diagnosis", "result"}) {
            deleteFile(name);
        }
        new Thread(() -> {
            int rc = -1;
            try {
                File dir = getFilesDir();
                child = command(intent).directory(dir).redirectOutput(new File(dir, "result"))
                        .redirectError(new File(dir, "diagnosis")).start();
                rc = child.waitFor();
                if (mihomo != null && (!mihomo.isAlive() || !xray.isAlive())) rc = -3;
            } catch (IOException failure) {
                rc = -2;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } finally {
                stopChildren();
                try (FileOutputStream out = openFileOutput("exit", MODE_PRIVATE)) {
                    out.write(Integer.toString(rc).getBytes(StandardCharsets.US_ASCII));
                } catch (IOException ignored) {}
                stopSelf();
            }
        }, "probe-runner").start();
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() {
        stopChildren();
        super.onDestroy();
    }
}
