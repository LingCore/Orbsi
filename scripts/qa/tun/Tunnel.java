package dev.orbsi.tunqa;
import android.app.*;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.*;
public final class Tunnel extends VpnService {
    static {System.loadLibrary("runner");}
    private static native int run(int fd,String binary,String libs,String home);
    private boolean busy;
    @Override public int onStartCommand(Intent intent,int flags,int id) {
        if (busy) return START_NOT_STICKY;
        busy=true;
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel("qa","QA",NotificationManager.IMPORTANCE_LOW));
        startForeground(1,new Notification.Builder(this,"qa").setContentTitle("TUN comparison")
                .setSmallIcon(android.R.drawable.stat_notify_sync).build());
        new Thread(()->{
            int result=-1;
            try {
                Builder b=new Builder().setSession("Orbsi TUN QA").setMtu(1280)
                    .addAllowedApplication(getPackageName()).addAddress("198.18.0.1",30)
                    .addRoute("198.18.0.0",16).addRoute("192.0.2.0",24)
                    .addDnsServer("198.18.0.2").setBlocking(false);
                try(ParcelFileDescriptor tun=b.establish()){
                    if(tun!=null){
                        String libs=getApplicationInfo().nativeLibraryDir;
                        result=run(tun.getFd(),libs+"/libbench.so",libs,getFilesDir().getPath());
                    }
                }
            } catch(Exception ignored) {result=-2;}
            try(PrintWriter out=new PrintWriter(new File(getFilesDir(),"exit"))){out.println(result);}
            catch(IOException ignored){}
            stopSelf();
        }).start();
        return START_NOT_STICKY;
    }
}
