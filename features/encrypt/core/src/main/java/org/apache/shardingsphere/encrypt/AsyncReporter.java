/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.apache.shardingsphere.encrypt;

import java.io.IOException;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public final class AsyncReporter {
    
    private static final int MAX_PENDING_REQUESTS = 1000;
    
    private static final int CONNECT_TIMEOUT_MILLIS = 100;
    
    private static final int READ_TIMEOUT_MILLIS = 300;
    
    private final AtomicInteger pendingRequests = new AtomicInteger(0);
    
    private final AtomicBoolean closed = new AtomicBoolean(false);
    
    private final ExecutorService executorService = Executors.newFixedThreadPool(2, new ThreadFactory() {
        
        @Override
        public Thread newThread(final Runnable runnable) {
            Thread result = new Thread(runnable, "encrypt-async-reporter");
            result.setDaemon(true);
            return result;
        }
    });
    
    public void asyncReport(final String url, final String body) {
        if (closed.get() || null == url || url.trim().isEmpty()) {
            return;
        }
        int currentPending = pendingRequests.incrementAndGet();
        if (currentPending > MAX_PENDING_REQUESTS) {
            pendingRequests.decrementAndGet();
            return;
        }
        try {
            executorService.execute(() -> report(url, body));
        } catch (final RejectedExecutionException ignored) {
            decrementPendingRequests();
        }
    }
    
    private void report(final String url, final String body) {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(CONNECT_TIMEOUT_MILLIS);
            connection.setReadTimeout(READ_TIMEOUT_MILLIS);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            byte[] payload = (null == body ? "" : body).getBytes(StandardCharsets.UTF_8);
            connection.setRequestProperty("Content-Length", String.valueOf(payload.length));
            try (OutputStream outputStream = connection.getOutputStream()) {
                outputStream.write(payload);
            }
            connection.getResponseCode();
        } catch (final IOException ignored) {
        } finally {
            if (null != connection) {
                connection.disconnect();
            }
            decrementPendingRequests();
        }
    }
    
    private void decrementPendingRequests() {
        pendingRequests.updateAndGet(value -> value > 0 ? value - 1 : 0);
    }
    
    public void shutdown() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        executorService.shutdown();
        try {
            if (!executorService.awaitTermination(1L, TimeUnit.SECONDS)) {
                executorService.shutdownNow();
            }
        } catch (final InterruptedException ignored) {
            executorService.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
