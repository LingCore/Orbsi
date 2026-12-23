package dev.orbsi.tunqa;
import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
public final class Launch extends Activity {
    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        Intent auth = VpnService.prepare(this);
        if (auth != null) startActivityForResult(auth,1); else launch();
    }
    @Override protected void onActivityResult(int req,int res,Intent data) {
        if (res==RESULT_OK) launch(); else finish();
    }
    private void launch() {
        startForegroundService(new Intent(this,Tunnel.class));
        finish();
    }
}
