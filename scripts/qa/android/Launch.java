package dev.orbsi.netprobe;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

public final class Launch extends Activity {
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        Intent request = new Intent(this, ProbeService.class);
        if (getIntent().getExtras() != null) request.putExtras(getIntent().getExtras());
        startForegroundService(request);
        finish();
    }
}
