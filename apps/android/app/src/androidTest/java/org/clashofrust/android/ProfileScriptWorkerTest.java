package org.clashofrust.android;

import static org.junit.Assert.*;

import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;

@RunWith(AndroidJUnit4.class)
public final class ProfileScriptWorkerTest {
    @Test public void isolatedWorkerRoundTripsMoreThanOneBinderTransaction() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        char[] fixture = new char[1_100_000];
        Arrays.fill(fixture, 'x');
        String largeField = new String(fixture);
        byte[] config = new JSONObject().put("fixture", largeField)
            .put("rules", new JSONArray())
            .toString().getBytes(StandardCharsets.UTF_8);
        assertTrue(config.length > 1024 * 1024);
        byte[] source = "function main(config) { config.rules = ['MATCH,DIRECT']; return config; }"
            .getBytes(StandardCharsets.UTF_8);

        byte[] candidate = ProfileScriptWorker.evaluate(context, source, config);
        JSONObject result = new JSONObject(new String(candidate, StandardCharsets.UTF_8));
        assertEquals(largeField, result.getString("fixture"));
        assertEquals("MATCH,DIRECT", result.getJSONArray("rules").getString(0));
    }

    @Test public void rejectedScriptDoesNotLeakTextOrPreventTheNextRequest() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        byte[] config = "{}".getBytes(StandardCharsets.UTF_8);
        byte[] invalid = "function main(c) { throw Error('private fixture text'); }"
            .getBytes(StandardCharsets.UTF_8);
        IOException error = assertThrows(IOException.class,
            () -> ProfileScriptWorker.evaluate(context, invalid, config));
        assertFalse(error.toString().contains("private fixture text"));
        byte[] valid = "function main(c) { return null; }".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(config, ProfileScriptWorker.evaluate(context, valid, config));
    }
}
