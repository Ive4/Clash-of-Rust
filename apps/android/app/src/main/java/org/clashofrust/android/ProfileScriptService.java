package org.clashofrust.android;

import android.app.Service;
import android.content.Intent;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicLong;

public final class ProfileScriptService extends Service {
    static { System.loadLibrary("clash_mobile"); }

    static final int RUN = 1;
    static final int CANCEL = 2;
    static final String GENERATION = "generation";
    static final String REQUEST_FD = "request";
    static final String REPLY_FD = "reply";

    private final AtomicLong running = new AtomicLong();
    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Messenger incoming = new Messenger(
        new Handler(Looper.getMainLooper(), this::handle));

    @Override public IBinder onBind(Intent intent) {
        if (Process.myUid() == getApplicationInfo().uid) return null;
        return incoming.getBinder();
    }

    @Override public void onDestroy() {
        executor.shutdownNow();
        if (running.get() != 0) terminate();
        super.onDestroy();
    }

    private boolean handle(Message message) {
        if (message.sendingUid != getApplicationInfo().uid) return false;
        long generation = message.getData().getLong(GENERATION);
        if (message.what == CANCEL) {
            if (generation > 0 && running.get() == generation) terminate();
            return true;
        }
        if (message.what != RUN) return false;
        ParcelFileDescriptor request = descriptor(message, REQUEST_FD);
        ParcelFileDescriptor reply = descriptor(message, REPLY_FD);
        if (request == null || reply == null || generation <= 0
                || !running.compareAndSet(0, generation)) {
            close(request);
            close(reply);
            return true;
        }
        try {
            executor.execute(() -> run(request, reply, generation));
        } catch (RejectedExecutionException stopped) {
            running.compareAndSet(generation, 0);
            close(request);
            close(reply);
        }
        return true;
    }

    private void run(ParcelFileDescriptor request, ParcelFileDescriptor reply, long generation) {
        try (ParcelFileDescriptor.AutoCloseInputStream source =
                 new ParcelFileDescriptor.AutoCloseInputStream(request);
             ParcelFileDescriptor.AutoCloseOutputStream result =
                 new ParcelFileDescriptor.AutoCloseOutputStream(reply)) {
            ProfileScriptWire.serve(source, result, generation, (script, config) ->
                ProfileScriptWire.runBounded(ProfileScriptService::nativeEvaluate, script, config, this::terminate));
        } catch (IOException closed) {
            // Unbinding, malformed data, and a dead caller all close this one-shot exchange.
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        } finally {
            running.compareAndSet(generation, 0);
        }
    }

    private void terminate() {
        if (Process.myUid() != getApplicationInfo().uid) Process.killProcess(Process.myPid());
    }

    @SuppressWarnings("deprecation")
    private static ParcelFileDescriptor descriptor(Message message, String key) {
        return message.getData().getParcelable(key);
    }

    private static void close(ParcelFileDescriptor descriptor) {
        if (descriptor != null) {
            try { descriptor.close(); } catch (IOException ignored) {}
        }
    }

    private static native byte[] nativeEvaluate(byte[] source, byte[] config);
}
