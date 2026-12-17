/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.Closeable;
import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.CompletionHandler;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLSession;

import org.junit.After;
import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.res.StringManager;

/**
 * Regression tests for CVE-2024-38286. A TLS peer that keeps triggering
 * post-handshake messages (e.g. TLS 1.3 key updates) drives the server's
 * {@link SSLEngine} into reporting {@link HandshakeStatus#NEED_WRAP} after
 * every {@code unwrap()}. If Tomcat never wraps that handshake data, or never
 * limits how much of it is queued, the data queued inside the SSLEngine grows
 * without bound.
 * <p>
 * The SSLEngine is replaced by a stub that consumes network input and reports
 * NEED_WRAP, which reproduces the attack without a real TLS peer.
 * {@link SecureNioChannel} must wrap the handshake data immediately when it
 * can and must refuse to queue a second pending wrap.
 * {@link SecureNio2Channel} must cap the number of queued handshake wraps.
 * Both must clear their state when application data is wrapped and when the
 * channel is recycled.
 */
public class TestSecureNioChannelHandshakeWrap {

    private static final StringManager sm = StringManager.getManager(SecureNioChannel.class);

    // Mirrors SecureNio2Channel.HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT
    private static final int NIO2_LIMIT = 100;

    // Number of NEED_WRAP reports the attacker triggers in a single read
    private static final int ATTACK_LENGTH = NIO2_LIMIT * 10;

    private ServerSocketChannel server;
    private SocketChannel client;
    private SocketChannel accepted;

    private AsynchronousServerSocketChannel asyncServer;
    private AsynchronousSocketChannel asyncClient;
    private AsynchronousSocketChannel asyncAccepted;

    @After
    public void tearDown() {
        close(client);
        close(accepted);
        close(server);
        close(asyncClient);
        close(asyncAccepted);
        close(asyncServer);
    }


    // ---- SecureNioChannel (NIO) ---------------------------------------------

    /**
     * NEED_WRAP reported while previous handshake data has not yet been
     * written must be remembered once and rejected the second time rather
     * than letting the SSLEngine queue more handshake data.
     */
    @Test
    public void testNioReadRejectsPendingHandshakeWrap() throws Exception {
        NeedWrapSSLEngine engine = new NeedWrapSSLEngine();
        SecureNioChannel channel = createNioChannel(engine);
        markOutboundPending(channel);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        // First NEED_WRAP: the wrap is deferred but must not fail
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));

        // Second NEED_WRAP while a wrap is still pending: must fail
        sendFromPeer();
        try {
            channel.read(dst);
            Assert.fail("Expected an IOException for the pending handshake wrap");
        } catch (IOException ioe) {
            assertMessage("channel.nio.ssl.handshakeWrapPending", ioe);
        }
        Assert.assertEquals(0, engine.getWrapCount());
    }


    /**
     * The scattering read carries the same NEED_WRAP handling and must be
     * throttled too.
     */
    @Test
    public void testNioScatteringReadRejectsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = createNioChannel(new NeedWrapSSLEngine());
        markOutboundPending(channel);

        ByteBuffer[] dsts = new ByteBuffer[] { ByteBuffer.allocate(8192) };
        channel.read(dsts, 0, 1);
        Assert.assertTrue(getNeedHandshakeWrap(channel));

        sendFromPeer();
        try {
            channel.read(dsts, 0, 1);
            Assert.fail("Expected an IOException for the pending handshake wrap");
        } catch (IOException ioe) {
            assertMessage("channel.nio.ssl.handshakeWrapPending", ioe);
        }
    }


    /**
     * When there is no outstanding network output the handshake data must be
     * wrapped (and so removed from the SSLEngine) straight away.
     */
    @Test
    public void testNioReadWrapsHandshakeDataImmediately() throws Exception {
        NeedWrapSSLEngine engine = new NeedWrapSSLEngine();
        SecureNioChannel channel = createNioChannel(engine);
        markOutboundEmpty(channel);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        for (int i = 0; i < 5; i++) {
            if (i > 0) {
                sendFromPeer();
            }
            channel.read(dst);
            Assert.assertEquals(i + 1, engine.getWrapCount());
            Assert.assertFalse(getNeedHandshakeWrap(channel));
        }
    }


    /**
     * Wrapping application data also wraps any pending handshake data so the
     * pending flag must be cleared, otherwise a well-behaved client that
     * re-keys more than once would have its connection closed.
     */
    @Test
    public void testNioWriteClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = createNioChannel(new NeedWrapSSLEngine());
        markOutboundPending(channel);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));

        channel.write(ByteBuffer.wrap(new byte[16]));
        Assert.assertFalse(getNeedHandshakeWrap(channel));

        // A further NEED_WRAP is accepted again
        markOutboundPending(channel);
        sendFromPeer();
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));
    }


    /**
     * Same as {@link #testNioWriteClearsPendingHandshakeWrap()} for the
     * gathering write.
     */
    @Test
    public void testNioGatheringWriteClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = createNioChannel(new NeedWrapSSLEngine());
        markOutboundPending(channel);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));

        channel.write(new ByteBuffer[] { ByteBuffer.wrap(new byte[16]) }, 0, 1);
        Assert.assertFalse(getNeedHandshakeWrap(channel));

        markOutboundPending(channel);
        sendFromPeer();
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));
    }


    /**
     * A recycled channel must not inherit the pending flag of the previous
     * connection.
     */
    @Test
    public void testNioResetClearsPendingHandshakeWrap() throws Exception {
        SecureNioChannel channel = createNioChannel(new NeedWrapSSLEngine());
        markOutboundPending(channel);

        ByteBuffer dst = ByteBuffer.allocate(8192);
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));

        channel.reset(accepted, null);
        Assert.assertFalse(getNeedHandshakeWrap(channel));

        // The first NEED_WRAP on the new connection must not fail
        channel.sslEngine = new NeedWrapSSLEngine();
        channel.handshakeComplete = true;
        markOutboundPending(channel);
        sendFromPeer();
        channel.read(dst);
        Assert.assertTrue(getNeedHandshakeWrap(channel));
    }


    // ---- SecureNio2Channel (NIO2) -------------------------------------------

    /**
     * A single network read that triggers a flood of NEED_WRAP reports must
     * fail once the limit is exceeded.
     */
    @Test
    public void testNio2ReadThrottlesHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = createNio2Channel(ATTACK_LENGTH);

        try {
            channel.read(ByteBuffer.allocate(8192)).get();
            Assert.fail("Expected an ExecutionException once the handshake wrap queue limit was exceeded");
        } catch (ExecutionException ee) {
            assertMessage("channel.nio.ssl.handshakeWrapQueueTooLong", ee.getCause());
        }
        Assert.assertEquals(NIO2_LIMIT + 1, getHandshakeWrapQueueLength(channel));
    }


    /**
     * The completion handler based read must be throttled too.
     */
    @Test
    public void testNio2CompletionHandlerReadThrottlesHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = createNio2Channel(ATTACK_LENGTH);

        CapturingHandler<Integer> handler = new CapturingHandler<>();
        channel.read(ByteBuffer.allocate(8192), 0, TimeUnit.MILLISECONDS, null, handler);
        handler.await();

        Assert.assertNull(handler.result);
        Assert.assertTrue("Unexpected failure: " + handler.failure,
                handler.failure instanceof ExecutionException);
        assertMessage("channel.nio.ssl.handshakeWrapQueueTooLong", handler.failure.getCause());
    }


    /**
     * The completion handler based scattering read must be throttled too.
     */
    @Test
    public void testNio2CompletionHandlerScatteringReadThrottlesHandshakeWrapQueue() throws Exception {
        SecureNio2Channel channel = createNio2Channel(ATTACK_LENGTH);

        CapturingHandler<Long> handler = new CapturingHandler<>();
        channel.read(new ByteBuffer[] { ByteBuffer.allocate(8192) }, 0, 1, 0, TimeUnit.MILLISECONDS,
                null, handler);
        handler.await();

        Assert.assertNull(handler.result);
        Assert.assertTrue("Unexpected failure: " + handler.failure,
                handler.failure instanceof ExecutionException);
        assertMessage("channel.nio.ssl.handshakeWrapQueueTooLong", handler.failure.getCause());
    }


    /**
     * A number of NEED_WRAP reports below the limit must be tolerated.
     */
    @Test
    public void testNio2ReadBelowLimit() throws Exception {
        int count = NIO2_LIMIT / 2;
        SecureNio2Channel channel = createNio2Channel(count);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(count, getHandshakeWrapQueueLength(channel));
    }


    /**
     * The queue length must accumulate across reads, otherwise the attack
     * just needs to be spread across several network reads.
     */
    @Test
    public void testNio2HandshakeWrapQueueAccumulatesAcrossReads() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = createNio2Channel(perRead);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));

        fillNetInBuffer(channel, perRead);
        try {
            channel.read(ByteBuffer.allocate(8192)).get();
            Assert.fail("Expected an ExecutionException once the handshake wrap queue limit was exceeded");
        } catch (ExecutionException ee) {
            assertMessage("channel.nio.ssl.handshakeWrapQueueTooLong", ee.getCause());
        }
    }


    /**
     * Wrapping application data also wraps any queued handshake data so the
     * queue length must be reset.
     */
    @Test
    public void testNio2WriteResetsHandshakeWrapQueue() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = createNio2Channel(perRead);
        channel.sc = asyncLoopback();

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));

        markOutboundEmpty(channel);
        Assert.assertEquals(16, channel.write(ByteBuffer.wrap(new byte[16])).get().intValue());
        Assert.assertEquals(0, getHandshakeWrapQueueLength(channel));

        // The same number of NEED_WRAP reports is therefore accepted again
        fillNetInBuffer(channel, perRead);
        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));
    }


    /**
     * Same as {@link #testNio2WriteResetsHandshakeWrapQueue()} for the
     * completion handler based write.
     */
    @Test
    public void testNio2CompletionHandlerWriteResetsHandshakeWrapQueue() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = createNio2Channel(perRead);
        channel.sc = asyncLoopback();

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));

        CapturingHandler<Integer> handler = new CapturingHandler<>();
        channel.write(ByteBuffer.wrap(new byte[16]), 10, TimeUnit.SECONDS, null, handler);
        handler.await();
        Assert.assertNull(handler.failure);
        Assert.assertEquals(Integer.valueOf(16), handler.result);
        Assert.assertEquals(0, getHandshakeWrapQueueLength(channel));

        fillNetInBuffer(channel, perRead);
        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));
    }


    /**
     * A recycled channel must not inherit the queue length of the previous
     * connection.
     */
    @Test
    public void testNio2ResetClearsHandshakeWrapQueue() throws Exception {
        int perRead = (NIO2_LIMIT / 2) + 10;
        SecureNio2Channel channel = createNio2Channel(perRead);

        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));

        channel.reset(null, null);
        Assert.assertEquals(0, getHandshakeWrapQueueLength(channel));

        // The same number of NEED_WRAP reports is accepted on the new connection
        channel.sslEngine = new NeedWrapSSLEngine(1);
        setHandshakeComplete(channel);
        fillNetInBuffer(channel, perRead);
        Assert.assertEquals(0, channel.read(ByteBuffer.allocate(8192)).get().intValue());
        Assert.assertEquals(perRead, getHandshakeWrapQueueLength(channel));
    }


    @Test
    public void testNio2HandshakeWrapQueueLimit() throws Exception {
        Field limit = SecureNio2Channel.class.getDeclaredField("HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT");
        Assert.assertTrue(Modifier.isStatic(limit.getModifiers()));
        limit.setAccessible(true);
        Assert.assertEquals(NIO2_LIMIT, limit.getInt(null));
    }


    // ---- Helpers ------------------------------------------------------------

    private SecureNioChannel createNioChannel(SSLEngine engine) throws IOException {
        server = ServerSocketChannel.open();
        server.socket().bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        client = SocketChannel.open(new InetSocketAddress(InetAddress.getByName("localhost"),
                server.socket().getLocalPort()));
        accepted = server.accept();
        accepted.configureBlocking(true);

        SecureNioChannel channel =
                new SecureNioChannel(new SocketBufferHandler(8192, 8192, false), new NioEndpoint());
        channel.reset(accepted, null);
        channel.sslEngine = engine;
        channel.handshakeComplete = true;

        // Network data that the SSLEngine will be asked to unwrap
        sendFromPeer();
        return channel;
    }


    private void sendFromPeer() throws IOException {
        ByteBuffer data = ByteBuffer.wrap(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 });
        while (data.hasRemaining()) {
            client.write(data);
        }
    }


    /*
     * Simulates handshake data from an earlier wrap that has not yet been
     * written to the network.
     */
    private static void markOutboundPending(SecureNioChannel channel) {
        channel.netOutBuffer.clear();
        channel.netOutBuffer.put((byte) 0);
        channel.netOutBuffer.flip();
    }


    private static void markOutboundEmpty(SecureNioChannel channel) {
        channel.netOutBuffer.clear();
        channel.netOutBuffer.flip();
    }


    private static void markOutboundEmpty(SecureNio2Channel channel) {
        channel.netOutBuffer.clear();
        channel.netOutBuffer.flip();
    }


    private static boolean getNeedHandshakeWrap(SecureNioChannel channel) throws Exception {
        Field f = SecureNioChannel.class.getDeclaredField("needHandshakeWrap");
        f.setAccessible(true);
        return f.getBoolean(channel);
    }


    /*
     * The NIO2 channel is driven without a network read: with data already in
     * the network input buffer the read is processed straight away.
     */
    private static SecureNio2Channel createNio2Channel(int netInBytes) throws Exception {
        SecureNio2Channel channel =
                new SecureNio2Channel(new SocketBufferHandler(8192, 8192, false), new Nio2Endpoint());
        // One byte is consumed per unwrap() so one read triggers many NEED_WRAP reports
        channel.sslEngine = new NeedWrapSSLEngine(1);
        setHandshakeComplete(channel);
        fillNetInBuffer(channel, netInBytes);
        return channel;
    }


    private static void setHandshakeComplete(SecureNio2Channel channel) throws Exception {
        Field f = SecureNio2Channel.class.getDeclaredField("handshakeComplete");
        f.setAccessible(true);
        f.setBoolean(channel, true);
    }


    private static void fillNetInBuffer(SecureNio2Channel channel, int bytes) {
        for (int i = 0; i < bytes; i++) {
            channel.netInBuffer.put((byte) i);
        }
    }


    private static int getHandshakeWrapQueueLength(SecureNio2Channel channel) throws Exception {
        Field f = SecureNio2Channel.class.getDeclaredField("handshakeWrapQueueLength");
        f.setAccessible(true);
        return ((AtomicInteger) f.get(channel)).get();
    }


    private AsynchronousSocketChannel asyncLoopback() throws Exception {
        asyncServer = AsynchronousServerSocketChannel.open();
        asyncServer.bind(new InetSocketAddress(InetAddress.getByName("localhost"), 0));
        asyncClient = AsynchronousSocketChannel.open();
        asyncClient.connect(asyncServer.getLocalAddress()).get();
        asyncAccepted = asyncServer.accept().get();
        return asyncAccepted;
    }


    private static void assertMessage(String key, Throwable t) {
        String expected = sm.getString(key);
        Assert.assertNotNull("Missing message for key [" + key + "]", expected);
        Assert.assertTrue("Unexpected exception: " + t, t instanceof IOException);
        Assert.assertEquals(expected, t.getMessage());
    }


    private static void close(Closeable c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException ignore) {
                // Ignore
            }
        }
    }


    private static class CapturingHandler<V> implements CompletionHandler<V,Object> {

        private final CountDownLatch latch = new CountDownLatch(1);
        private volatile V result;
        private volatile Throwable failure;

        @Override
        public void completed(V result, Object attachment) {
            this.result = result;
            latch.countDown();
        }

        @Override
        public void failed(Throwable exc, Object attachment) {
            this.failure = exc;
            latch.countDown();
        }

        public void await() throws InterruptedException {
            Assert.assertTrue("Timed out waiting for the completion handler",
                    latch.await(10, TimeUnit.SECONDS));
        }
    }


    /**
     * An SSLEngine that consumes network input without producing any
     * application data and always reports NEED_WRAP, as the JSSE engine does
     * while it has post-handshake messages queued for the peer.
     */
    private static class NeedWrapSSLEngine extends SSLEngine {

        private final int bytesPerUnwrap;
        private int wrapCount = 0;

        /*
         * Consume all available network input on each unwrap.
         */
        NeedWrapSSLEngine() {
            this(0);
        }

        NeedWrapSSLEngine(int bytesPerUnwrap) {
            this.bytesPerUnwrap = bytesPerUnwrap;
        }

        int getWrapCount() {
            return wrapCount;
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
            int consumed = src.remaining();
            if (bytesPerUnwrap > 0 && consumed > bytesPerUnwrap) {
                consumed = bytesPerUnwrap;
            }
            src.position(src.position() + consumed);
            return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, consumed, 0);
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
            wrapCount++;
            int consumed = 0;
            for (int i = offset; i < offset + length; i++) {
                consumed += srcs[i].remaining();
                srcs[i].position(srcs[i].limit());
            }
            return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, consumed, 0);
        }

        @Override
        public Runnable getDelegatedTask() {
            return null;
        }

        @Override
        public void closeInbound() {
        }

        @Override
        public boolean isInboundDone() {
            return false;
        }

        @Override
        public void closeOutbound() {
        }

        @Override
        public boolean isOutboundDone() {
            return false;
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public SSLSession getSession() {
            return null;
        }

        @Override
        public void beginHandshake() {
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return HandshakeStatus.NOT_HANDSHAKING;
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return false;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
        }

        @Override
        public boolean getNeedClientAuth() {
            return false;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }
    }
}
