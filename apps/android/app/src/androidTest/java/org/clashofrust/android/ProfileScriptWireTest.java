package org.clashofrust.android;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

public final class ProfileScriptWireTest {
    private static final long GENERATION = 17;
    private static final byte[] SCRIPT = "function main(c) { return c; }".getBytes(StandardCharsets.UTF_8);
    private static final byte[] CONFIG = "{\"rules\":[]}".getBytes(StandardCharsets.UTF_8);

    @Test public void roundTripRequiresTheCurrentGeneration() throws Exception {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        DataOutputStream upload = new DataOutputStream(request);
        ProfileScriptWire.writeRequest(upload, GENERATION, SCRIPT, CONFIG);
        ProfileScriptWire.begin(upload);

        ByteArrayOutputStream response = new ByteArrayOutputStream();
        ProfileScriptWire.serve(new ByteArrayInputStream(request.toByteArray()), response, GENERATION, (script, config) -> {
            assertArrayEquals(SCRIPT, script);
            assertArrayEquals(CONFIG, config);
            return config;
        });
        DataInputStream result = new DataInputStream(new ByteArrayInputStream(response.toByteArray()));
        ProfileScriptWire.awaitReady(result, GENERATION);
        ProfileScriptWire.awaitDone(result, GENERATION);
        assertArrayEquals(CONFIG, ProfileScriptWire.readResult(result));
        assertEquals(-1, result.read());

        assertThrows(IOException.class, () -> ProfileScriptWire.serve(
            new ByteArrayInputStream(request.toByteArray()), new ByteArrayOutputStream(),
            GENERATION + 1, (script, config) -> { throw new AssertionError("stale request ran"); }));
        assertThrows(IOException.class, () -> ProfileScriptWire.awaitReady(
            new DataInputStream(new ByteArrayInputStream(response.toByteArray())), GENERATION + 1));
    }

    @Test public void aConnectionWithoutStartCannotEvaluate() throws Exception {
        ByteArrayOutputStream request = new ByteArrayOutputStream();
        ProfileScriptWire.writeRequest(new DataOutputStream(request), GENERATION, SCRIPT, CONFIG);
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        assertThrows(IOException.class, () -> ProfileScriptWire.serve(
            new ByteArrayInputStream(request.toByteArray()), response, GENERATION,
            (script, config) -> { throw new AssertionError("request without start ran"); }));
        DataInputStream reply = new DataInputStream(new ByteArrayInputStream(response.toByteArray()));
        ProfileScriptWire.awaitReady(reply, GENERATION);
        assertEquals(-1, reply.read());
    }

    @Test public void rejectsOutOfRangeFramesBeforeReadingPayload() throws Exception {
        for (int length : new int[]{-1, ProfileScriptWire.MAX_SOURCE_BYTES + 1}) {
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            DataOutputStream malformed = new DataOutputStream(request);
            malformed.writeInt(ProfileScriptWire.REQUEST);
            malformed.writeLong(GENERATION);
            malformed.writeInt(length);
            ByteArrayOutputStream response = new ByteArrayOutputStream();
            assertThrows(IOException.class, () -> ProfileScriptWire.serve(
                new ByteArrayInputStream(request.toByteArray()), response, GENERATION,
                (script, config) -> { throw new AssertionError("oversized request ran"); }));
            assertEquals(0, response.size());
        }

        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        DataOutputStream malformed = new DataOutputStream(reply);
        malformed.writeByte(ProfileScriptWire.CANDIDATE);
        malformed.writeInt(ProfileScriptWire.MAX_CONFIG_BYTES + 1);
        assertThrows(IOException.class, () -> ProfileScriptWire.readResult(
            new DataInputStream(new ByteArrayInputStream(reply.toByteArray()))));
    }

    @Test public void watchdogSignalsIndependentlyOfBlockedEvaluation() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger terminations = new AtomicInteger();
        FutureTask<byte[]> request = new FutureTask<>(() -> ProfileScriptWire.runBounded((s, c) -> {
            release.await();
            return c;
        }, SCRIPT, CONFIG, () -> {
            terminations.incrementAndGet();
            release.countDown();
        }));
        Thread caller = new Thread(request);
        caller.start();
        try {
            assertNull(request.get(5, TimeUnit.SECONDS));
            assertEquals(1, terminations.get());
        } finally {
            release.countDown();
            caller.join(1_000);
        }
    }
}
