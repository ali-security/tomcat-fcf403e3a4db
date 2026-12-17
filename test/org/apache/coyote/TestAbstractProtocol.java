/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.CompletionHandler;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import javax.servlet.ServletInputStream;
import javax.servlet.ServletOutputStream;
import javax.servlet.http.HttpUpgradeHandler;
import javax.servlet.http.WebConnection;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.http11.upgrade.InternalHttpUpgradeHandler;
import org.apache.juli.logging.Log;
import org.apache.juli.logging.LogFactory;
import org.apache.tomcat.util.net.AbstractEndpoint.Handler.SocketState;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.NioChannel;
import org.apache.tomcat.util.net.NioEndpoint;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLSupport;
import org.apache.tomcat.util.net.SendfileDataBase;
import org.apache.tomcat.util.net.SendfileState;
import org.apache.tomcat.util.net.SocketBufferHandler;
import org.apache.tomcat.util.net.SocketEvent;
import org.apache.tomcat.util.net.SocketWrapperBase;

/**
 * Tests for {@link AbstractProtocol.ConnectionHandler}.
 * <p>
 * The tests in this class target CVE-2021-43980 (a processor is recycled
 * while it is still being used). The connection handler has to take complete
 * ownership of the processor while it is processing so that a concurrent
 * {@link AbstractProtocol.ConnectionHandler#release(SocketWrapperBase)} - the
 * endpoint closing the connection from another thread - cannot recycle it. If
 * it could, the processor would be added to the pool of recycled processors
 * twice and two connections would end up sharing it, with responses (or part
 * responses) going to the wrong client.
 */
public class TestAbstractProtocol {

    /**
     * {@link SocketWrapperBase#takeCurrentProcessor()} returns the current
     * processor and clears it.
     */
    @Test
    public void testTakeCurrentProcessor() throws Exception {
        TesterSocketWrapper wrapper = new TesterSocketWrapper(new NioEndpoint());
        Object processor = new Object();

        Assert.assertNull(wrapper.takeCurrentProcessor());

        wrapper.setCurrentProcessor(processor);
        Assert.assertSame(processor, wrapper.getCurrentProcessor());
        Assert.assertSame(processor, wrapper.takeCurrentProcessor());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertNull(wrapper.takeCurrentProcessor());
    }


    /**
     * Only one of several threads racing to take the current processor may
     * obtain it. This is what stops two threads recycling the same processor.
     */
    @Test
    public void testTakeCurrentProcessorIsAtomic() throws Exception {
        final int threadCount = 8;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        try {
            for (int round = 0; round < 50; round++) {
                final TesterSocketWrapper wrapper = new TesterSocketWrapper(new NioEndpoint());
                Object processor = new Object();
                wrapper.setCurrentProcessor(processor);

                final CyclicBarrier barrier = new CyclicBarrier(threadCount);
                List<Future<Object>> results = new ArrayList<>();
                for (int i = 0; i < threadCount; i++) {
                    results.add(executor.submit(() -> {
                        barrier.await(10, TimeUnit.SECONDS);
                        return wrapper.takeCurrentProcessor();
                    }));
                }
                int taken = 0;
                for (Future<Object> result : results) {
                    Object value = result.get(10, TimeUnit.SECONDS);
                    if (value != null) {
                        Assert.assertSame(processor, value);
                        taken++;
                    }
                }
                Assert.assertEquals("The processor must be taken by exactly one thread", 1, taken);
                Assert.assertNull(wrapper.getCurrentProcessor());
            }
        } finally {
            executor.shutdownNow();
        }
    }


    /**
     * CVE-2021-43980: while a container thread is using a connection's
     * Processor, the endpoint closes that connection on another thread (e.g. the
     * Poller after a timeout or an error), which releases the Processor
     * associated with the connection. The container thread then releases the
     * same Processor when it finishes, so the Processor is added to the pool of
     * recycled processors twice and two connections end up sharing it.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentClose() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper closedByEndpoint = new TesterSocketWrapper(endpoint);
        TesterProtocol protocol = new TesterProtocol(endpoint,
                () -> new TesterProcessor((processor, socketWrapper) -> {
                    if (socketWrapper == closedByEndpoint) {
                        // In the real server this happens on another thread
                        // (e.g. the Poller) while this thread is still using
                        // this Processor.
                        socketWrapper.close();
                        return SocketState.OPEN;
                    }
                    return SocketState.LONG;
                }));
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);

        Assert.assertEquals(SocketState.OPEN,
                handler.process(closedByEndpoint, SocketEvent.OPEN_READ));

        assertProcessorsNotShared(handler, endpoint);
    }


    /**
     * As {@link #testProcessorNotSharedAfterConcurrentClose()} but the request
     * processing then ends with the connection being closed.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentCloseThenClosed() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper closedByEndpoint = new TesterSocketWrapper(endpoint);
        TesterProtocol protocol = new TesterProtocol(endpoint,
                () -> new TesterProcessor((processor, socketWrapper) -> {
                    if (socketWrapper == closedByEndpoint) {
                        socketWrapper.close();
                        return SocketState.CLOSED;
                    }
                    return SocketState.LONG;
                }));
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);

        Assert.assertEquals(SocketState.CLOSED,
                handler.process(closedByEndpoint, SocketEvent.OPEN_READ));

        assertProcessorsNotShared(handler, endpoint);
    }


    /**
     * As {@link #testProcessorNotSharedAfterConcurrentClose()} but the request
     * processing then fails with an I/O error (as it will when the socket has
     * been closed underneath it), so the handler's error clean-up releases the
     * processor.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentCloseThenError() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper closedByEndpoint = new TesterSocketWrapper(endpoint);
        TesterProtocol protocol = new TesterProtocol(endpoint,
                () -> new TesterProcessor((processor, socketWrapper) -> {
                    if (socketWrapper == closedByEndpoint) {
                        socketWrapper.close();
                        throw new IOException("Socket closed");
                    }
                    return SocketState.LONG;
                }));
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);

        Assert.assertEquals(SocketState.CLOSED,
                handler.process(closedByEndpoint, SocketEvent.OPEN_READ));

        assertProcessorsNotShared(handler, endpoint);
    }


    /**
     * The endpoint releasing a connection from another thread while the
     * connection is being processed must not recycle the processor that is in
     * use.
     */
    @Test
    public void testConcurrentReleaseDoesNotRecycleProcessorInUse() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper wrapper = new TesterSocketWrapper(endpoint);
        final AtomicInteger recycleCountAfterConcurrentRelease = new AtomicInteger(-1);
        final List<AbstractProtocol.ConnectionHandler<NioChannel>> handlerHolder = new ArrayList<>();

        TesterProcessor inUse = new TesterProcessor((processor, socketWrapper) -> {
            // While this processor is processing, another thread (e.g. the
            // Poller handling a closed connection) releases the wrapper.
            Thread other = new Thread(() -> handlerHolder.get(0).release(wrapper));
            other.start();
            try {
                other.join(10000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            recycleCountAfterConcurrentRelease.set(processor.getRecycleCount());
            return SocketState.LONG;
        });
        TesterProtocol protocol = new TesterProtocol(endpoint, () -> inUse);
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);
        handlerHolder.add(handler);

        Assert.assertEquals(SocketState.LONG, handler.process(wrapper, SocketEvent.OPEN_READ));

        Assert.assertEquals("The processor was recycled while it was still in use",
                0, recycleCountAfterConcurrentRelease.get());
        Assert.assertEquals(0, inUse.getRecycleCount());
        Assert.assertSame(inUse, wrapper.getCurrentProcessor());
    }


    /**
     * While the handler is processing an event the processor belongs to the
     * handler: it is not associated with the wrapper. Afterwards it is either
     * associated with the wrapper again (the connection continues to need it)
     * or it has been released exactly once.
     */
    @Test
    public void testProcessorOwnershipDuringAndAfterProcessing() throws Exception {
        // LONG: processor stays associated with the wrapper
        TesterProcessor longProcessor = new TesterProcessor(SocketState.LONG);
        TesterSocketWrapper wrapper = doProcess(longProcessor, SocketState.LONG);
        Assert.assertNull("The wrapper must not be associated with the processor while it is processing",
                longProcessor.getCurrentProcessorSeenWhileProcessing());
        Assert.assertSame(longProcessor, wrapper.getCurrentProcessor());
        Assert.assertEquals(0, longProcessor.getRecycleCount());

        // OPEN: processor released and no longer associated with the wrapper
        TesterProcessor openProcessor = new TesterProcessor(SocketState.OPEN);
        wrapper = doProcess(openProcessor, SocketState.OPEN);
        Assert.assertNull(openProcessor.getCurrentProcessorSeenWhileProcessing());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertEquals(1, openProcessor.getRecycleCount());

        // CLOSED: processor released and no longer associated with the wrapper
        TesterProcessor closedProcessor = new TesterProcessor(SocketState.CLOSED);
        wrapper = doProcess(closedProcessor, SocketState.CLOSED);
        Assert.assertNull(closedProcessor.getCurrentProcessorSeenWhileProcessing());
        Assert.assertNull(wrapper.getCurrentProcessor());
        Assert.assertEquals(1, closedProcessor.getRecycleCount());
    }


    private static TesterSocketWrapper doProcess(final TesterProcessor processor,
            SocketState expected) throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        TesterProtocol protocol = new TesterProtocol(endpoint, () -> processor);
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);

        TesterSocketWrapper wrapper = new TesterSocketWrapper(endpoint);
        Assert.assertEquals(expected, handler.process(wrapper, SocketEvent.OPEN_READ));
        Assert.assertEquals(1, processor.getProcessCount());
        return wrapper;
    }


    /**
     * Releasing a connection recycles the processor associated with it exactly
     * once however many times the endpoint calls release.
     */
    @Test
    public void testReleaseWrapperRecyclesProcessorOnce() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        TesterProtocol protocol = new TesterProtocol(endpoint, null);
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(endpoint);

        TesterProcessor processor = new TesterProcessor(SocketState.LONG);
        wrapper.setCurrentProcessor(processor);

        handler.release(wrapper);
        handler.release(wrapper);

        Assert.assertEquals(1, processor.getRecycleCount());
        Assert.assertNull(wrapper.getCurrentProcessor());
    }


    /**
     * A timeout event that turns out not to be required is a NO-OP. It must
     * leave the processor associated with the connection so that the next
     * event for the connection is processed by the same processor.
     */
    @Test
    public void testNoOpTimeoutKeepsProcessorAssociatedWithWrapper() throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        TesterProtocol protocol = new TesterProtocol(endpoint, null);
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);
        TesterSocketWrapper wrapper = new TesterSocketWrapper(endpoint);

        // Neither async nor an upgrade so a timeout is not required
        TesterProcessor processor = new TesterProcessor(SocketState.LONG);
        wrapper.setCurrentProcessor(processor);

        Assert.assertEquals(SocketState.OPEN, handler.process(wrapper, SocketEvent.TIMEOUT));

        Assert.assertEquals(0, processor.getProcessCount());
        Assert.assertEquals(0, processor.getRecycleCount());
        Assert.assertSame(processor, wrapper.getCurrentProcessor());
    }


    /**
     * HTTP upgrade token present ({@code upgradeToken != null}): the endpoint
     * closing the connection while the upgrade processor is being created must
     * not release the HTTP/1.1 processor a second time.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentCloseDuringTokenUpgrade() throws Exception {
        doTestProcessorNotSharedAfterConcurrentCloseDuringUpgrade(true);
    }


    /**
     * Direct HTTP/2 connection ({@code upgradeToken == null}): the endpoint
     * closing the connection while the h2c processor is being created must not
     * release the HTTP/1.1 processor a second time.
     */
    @Test
    public void testProcessorNotSharedAfterConcurrentCloseDuringDirectHttp2Upgrade()
            throws Exception {
        doTestProcessorNotSharedAfterConcurrentCloseDuringUpgrade(false);
    }


    private void doTestProcessorNotSharedAfterConcurrentCloseDuringUpgrade(boolean useUpgradeToken)
            throws Exception {
        NioEndpoint endpoint = new NioEndpoint();
        final TesterSocketWrapper upgraded = new TesterSocketWrapper(endpoint);
        TesterProtocol protocol = new TesterProtocol(endpoint,
                () -> new TesterProcessor((processor, socketWrapper) -> {
                    if (socketWrapper == upgraded) {
                        return SocketState.UPGRADING;
                    }
                    return SocketState.LONG;
                }));
        if (useUpgradeToken) {
            protocol.setUpgradeToken(new UpgradeToken(new TesterUpgradeHandler(), null, null, "tester"));
        }
        // The upgrade processor is created after the HTTP/1.1 processor has
        // been released. Close the connection at that point, as the Poller may
        // do on another thread.
        protocol.setWhileCreatingUpgradeProcessor(() -> upgraded.close());
        AbstractProtocol.ConnectionHandler<NioChannel> handler = createHandler(protocol);

        Assert.assertEquals(SocketState.UPGRADED, handler.process(upgraded, SocketEvent.OPEN_READ));

        TesterProcessor http11Processor = protocol.getCreatedProcessors().get(0);
        Assert.assertEquals("The HTTP/1.1 processor was released more than once",
                1, http11Processor.getRecycleCount());

        assertProcessorsNotShared(handler, endpoint);
    }


    /**
     * Two new connections, both part way through a request, must not be given
     * the same Processor.
     */
    private static void assertProcessorsNotShared(AbstractProtocol.ConnectionHandler<NioChannel> handler,
            NioEndpoint endpoint) {
        TesterSocketWrapper wrapperA = new TesterSocketWrapper(endpoint);
        TesterSocketWrapper wrapperB = new TesterSocketWrapper(endpoint);
        Assert.assertEquals(SocketState.LONG, handler.process(wrapperA, SocketEvent.OPEN_READ));
        Assert.assertEquals(SocketState.LONG, handler.process(wrapperB, SocketEvent.OPEN_READ));

        Assert.assertNotNull(wrapperA.getCurrentProcessor());
        Assert.assertNotNull(wrapperB.getCurrentProcessor());
        Assert.assertNotSame("Two connections are sharing the same Processor (CVE-2021-43980)",
                wrapperA.getCurrentProcessor(), wrapperB.getCurrentProcessor());
    }


    private static AbstractProtocol.ConnectionHandler<NioChannel> createHandler(TesterProtocol protocol) {
        AbstractProtocol.ConnectionHandler<NioChannel> handler =
                new AbstractProtocol.ConnectionHandler<>(protocol);
        // Closing a socket wrapper releases its Processor via the handler
        protocol.getTesterEndpoint().setHandler(handler);
        return handler;
    }


    @FunctionalInterface
    private interface ProcessAction {
        SocketState process(TesterProcessor processor, SocketWrapperBase<?> socketWrapper)
                throws IOException;
    }


    /**
     * Stands in for {@code Http11Processor}. It reports what it sees of its
     * wrapper while it is processing and counts how often it is recycled.
     */
    private static class TesterProcessor implements Processor {

        private final ProcessAction action;
        private final AtomicInteger processCount = new AtomicInteger();
        private final AtomicInteger recycleCount = new AtomicInteger();
        private volatile Object currentProcessorSeenWhileProcessing = null;
        private volatile UpgradeToken upgradeToken = null;

        TesterProcessor(final SocketState result) {
            this((processor, socketWrapper) -> result);
        }

        TesterProcessor(ProcessAction action) {
            this.action = action;
        }

        void setUpgradeToken(UpgradeToken upgradeToken) {
            this.upgradeToken = upgradeToken;
        }

        int getProcessCount() {
            return processCount.get();
        }

        int getRecycleCount() {
            return recycleCount.get();
        }

        Object getCurrentProcessorSeenWhileProcessing() {
            return currentProcessorSeenWhileProcessing;
        }

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status)
                throws IOException {
            processCount.incrementAndGet();
            currentProcessorSeenWhileProcessing = socketWrapper.getCurrentProcessor();
            return action.process(this, socketWrapper);
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            return upgradeToken;
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            return null;
        }

        @Override
        public void recycle() {
            recycleCount.incrementAndGet();
        }

        @Override
        public boolean isUpgrade() {
            // Must be false so that release() returns this processor to the
            // pool of recycled processors, as it does for Http11Processor.
            return false;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }
    }


    /**
     * Stands in for the processor created for the new protocol once the upgrade
     * has taken place. Implements {@link WebConnection} because the upgrade
     * token code path casts the new processor to it.
     */
    private static class TesterUpgradedProcessor implements Processor, WebConnection {

        @Override
        public SocketState process(SocketWrapperBase<?> socketWrapper, SocketEvent status) {
            return SocketState.UPGRADED;
        }

        @Override
        public UpgradeToken getUpgradeToken() {
            throw new IllegalStateException();
        }

        @Override
        public ByteBuffer getLeftoverInput() {
            throw new IllegalStateException();
        }

        @Override
        public boolean isUpgrade() {
            return true;
        }

        @Override
        public boolean isAsync() {
            return false;
        }

        @Override
        public void timeoutAsync(long now) {
            // NO-OP
        }

        @Override
        public Request getRequest() {
            return null;
        }

        @Override
        public void recycle() {
            // NO-OP
        }

        @Override
        public void setSslSupport(SSLSupport sslSupport) {
            // NO-OP
        }

        @Override
        public void pause() {
            // NO-OP
        }

        @Override
        public boolean checkAsyncTimeoutGeneration() {
            return false;
        }

        @Override
        public ServletInputStream getInputStream() {
            return null;
        }

        @Override
        public ServletOutputStream getOutputStream() {
            return null;
        }

        @Override
        public void close() {
            // NO-OP
        }
    }


    private static class TesterUpgradeHandler implements HttpUpgradeHandler {

        @Override
        public void init(WebConnection connection) {
            // NO-OP
        }

        @Override
        public void destroy() {
            // NO-OP
        }
    }


    /**
     * Minimal {@link AbstractProtocol} that lets the test control the
     * processors the connection handler creates.
     */
    private static class TesterProtocol extends AbstractProtocol<NioChannel> {

        private static final Log log = LogFactory.getLog(TesterProtocol.class);

        private final NioEndpoint testerEndpoint;
        private final Supplier<TesterProcessor> processorFactory;
        private final List<TesterProcessor> createdProcessors = new ArrayList<>();
        private volatile UpgradeToken upgradeToken = null;
        private volatile Runnable whileCreatingUpgradeProcessor = null;

        TesterProtocol(NioEndpoint endpoint, Supplier<TesterProcessor> processorFactory) {
            super(endpoint);
            this.testerEndpoint = endpoint;
            this.processorFactory = processorFactory;
        }

        NioEndpoint getTesterEndpoint() {
            return testerEndpoint;
        }

        List<TesterProcessor> getCreatedProcessors() {
            return createdProcessors;
        }

        /**
         * Sets the upgrade token the processors created from now on will
         * return. If {@code null} an upgrade is treated as a direct HTTP/2
         * connection.
         */
        void setUpgradeToken(UpgradeToken upgradeToken) {
            this.upgradeToken = upgradeToken;
        }

        /**
         * Sets an action that runs while the upgrade processor is being created,
         * i.e. after the HTTP/1.1 processor has been released.
         */
        void setWhileCreatingUpgradeProcessor(Runnable whileCreatingUpgradeProcessor) {
            this.whileCreatingUpgradeProcessor = whileCreatingUpgradeProcessor;
        }

        private Processor newUpgradedProcessor() {
            Runnable action = whileCreatingUpgradeProcessor;
            if (action != null) {
                action.run();
            }
            return new TesterUpgradedProcessor();
        }

        @Override
        protected UpgradeProtocol getUpgradeProtocol(String name) {
            if (!"h2c".equals(name)) {
                return null;
            }
            return new TesterUpgradeProtocol();
        }

        @Override
        protected Processor createUpgradeProcessor(SocketWrapperBase<?> socket,
                UpgradeToken upgradeToken) {
            return newUpgradedProcessor();
        }

        @Override
        protected Processor createProcessor() {
            if (processorFactory == null) {
                throw new IllegalStateException("A new processor should not be required");
            }
            TesterProcessor processor = processorFactory.get();
            processor.setUpgradeToken(upgradeToken);
            createdProcessors.add(processor);
            return processor;
        }

        @Override
        protected UpgradeProtocol getNegotiatedProtocol(String name) {
            return null;
        }

        @Override
        protected Log getLog() {
            return log;
        }

        @Override
        protected String getNamePrefix() {
            return "tester";
        }

        @Override
        protected String getProtocolName() {
            return "Tester";
        }

        @Override
        public void addSslHostConfig(SSLHostConfig sslHostConfig) {
            // NO-OP
        }

        @Override
        public SSLHostConfig[] findSslHostConfigs() {
            return new SSLHostConfig[0];
        }

        @Override
        public void addUpgradeProtocol(UpgradeProtocol upgradeProtocol) {
            // NO-OP
        }

        @Override
        public UpgradeProtocol[] findUpgradeProtocols() {
            return new UpgradeProtocol[0];
        }


        private class TesterUpgradeProtocol implements UpgradeProtocol {

            @Override
            public String getHttpUpgradeName(boolean isSSLEnabled) {
                return "h2c";
            }

            @Override
            public byte[] getAlpnIdentifier() {
                return null;
            }

            @Override
            public String getAlpnName() {
                return null;
            }

            @Override
            public Processor getProcessor(SocketWrapperBase<?> socketWrapper, Adapter adapter) {
                return newUpgradedProcessor();
            }

            @Override
            public InternalHttpUpgradeHandler getInternalUpgradeHandler(
                    SocketWrapperBase<?> socketWrapper, Adapter adapter, Request request) {
                return null;
            }

            @Override
            public boolean accept(Request request) {
                return false;
            }
        }
    }


    /**
     * Minimal {@link SocketWrapperBase} backed by a real
     * {@link SocketBufferHandler}. Closing it releases its processor via the
     * endpoint's handler, as it does for a live connection.
     */
    private static class TesterSocketWrapper extends SocketWrapperBase<NioChannel> {

        TesterSocketWrapper(NioEndpoint endpoint) {
            super(null, endpoint);
            socketBufferHandler = new SocketBufferHandler(1024, 1024, false);
        }

        @Override
        protected void populateRemoteHost() {
            // NO-OP
        }

        @Override
        protected void populateRemoteAddr() {
            // NO-OP
        }

        @Override
        protected void populateRemotePort() {
            // NO-OP
        }

        @Override
        protected void populateLocalName() {
            // NO-OP
        }

        @Override
        protected void populateLocalAddr() {
            // NO-OP
        }

        @Override
        protected void populateLocalPort() {
            // NO-OP
        }

        @Override
        public int read(boolean block, byte[] b, int off, int len) throws IOException {
            return populateReadBuffer(b, off, len);
        }

        @Override
        public int read(boolean block, ByteBuffer to) throws IOException {
            return populateReadBuffer(to);
        }

        @Override
        public boolean isReadyForRead() throws IOException {
            return !socketBufferHandler.isReadBufferEmpty();
        }

        @Override
        public void setAppReadBufHandler(ApplicationBufferHandler handler) {
            // NO-OP
        }

        @Override
        protected void doClose() {
            // NO-OP
        }

        @Override
        protected void doWrite(boolean block, ByteBuffer from) throws IOException {
            // Discard
            from.position(from.limit());
        }

        @Override
        public void registerReadInterest() {
            // NO-OP
        }

        @Override
        public void registerWriteInterest() {
            // NO-OP
        }

        @Override
        public SendfileDataBase createSendfileData(String filename, long pos, long length) {
            return null;
        }

        @Override
        public SendfileState processSendfile(SendfileDataBase sendfileData) {
            return SendfileState.DONE;
        }

        @Override
        public void doClientAuth(SSLSupport sslSupport) throws IOException {
            // NO-OP
        }

        @Override
        public SSLSupport getSslSupport() {
            return null;
        }

        @Override
        protected <A> OperationState<A> newOperationState(boolean read, ByteBuffer[] buffers,
                int offset, int length, BlockingMode block, long timeout, TimeUnit unit,
                A attachment, CompletionCheck check, CompletionHandler<Long, ? super A> handler,
                Semaphore semaphore, VectoredIOCompletionHandler<A> completion) {
            throw new UnsupportedOperationException();
        }
    }
}
