package io.paymos.papermc.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Integration tests exercising the real Java 21 {@link java.net.http.HttpClient} inside
 * {@link PaymosClient} against a local loopback {@link HttpServer}.
 */
class PaymosClientHttpTest {

    private static final String TEST_PAYMENT_KEY = "pk_test_key";
    private static final String TEST_PAYOUT_KEY = "rk_test_key";
    private static final String TEST_SECRET = "sk_" + "test_" + "secret";
    private static final Clock FIXED_CLOCK = Clock.fixed(Instant.ofEpochSecond(1700000000L), ZoneOffset.UTC);

    private HttpServer server;
    private String baseUrl;

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void stopServer() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void productionConstructorRejectsPlaintextHttp() {
        assertThrows(IllegalArgumentException.class,
                () -> new PaymosClient(TEST_PAYMENT_KEY, TEST_SECRET, "http://api.paymos.io", Duration.ofSeconds(15)));
    }

    @Test
    void signedGetTimeVerifiesHeadersAndComputesSkew() {
        AtomicReference<String> seenAuth = new AtomicReference<>();
        AtomicReference<String> seenTimestamp = new AtomicReference<>();
        AtomicReference<String> seenUserAgent = new AtomicReference<>();

        server.createContext("/v1/time", exchange -> {
            seenAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            seenTimestamp.set(exchange.getRequestHeaders().getFirst("X-Request-Timestamp"));
            seenUserAgent.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            respond(exchange, 200, "application/json", "{\"server_time\":1700000012}");
        });

        try (PaymosClient client = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {
            PaymosClient.ServerTimeResponse time = client.getServerTimeAsync().join();
            assertEquals(1700000012L, time.serverTime());
            assertEquals(1700000000L, time.localTime());
            assertEquals(12L, time.skewSeconds());
        }

        String expectedAuth = PaymosSigner.authorizationHeader(
                TEST_PAYMENT_KEY, TEST_SECRET, "1700000000", "GET", "/v1/time", "", "");
        assertEquals(expectedAuth, seenAuth.get());
        assertEquals("1700000000", seenTimestamp.get());
        assertEquals(PaymosConstants.USER_AGENT, seenUserAgent.get());
    }

    @Test
    void createAndGetInvoiceVerifyHmacValidateCheckoutUrlsAndSanitizePaymentFields() {
        AtomicReference<String> seenPostAuth = new AtomicReference<>();
        AtomicReference<String> seenPostBody = new AtomicReference<>();

        server.createContext("/v1/invoices", exchange -> {
            if ("POST".equals(exchange.getRequestMethod())) {
                byte[] bodyBytes = exchange.getRequestBody().readAllBytes();
                seenPostBody.set(new String(bodyBytes, StandardCharsets.UTF_8));
                seenPostAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
                // M-4: 2xx response containing v1= text must still parse intact without pre-parse corruption
                String json = """
                        {
                          "invoice_id": "inv_74BPZFhr9qy9Uz2fbRkdJX",
                          "project_id": "prj_1",
                          "status": "awaiting_client",
                          "is_final": false,
                          "is_test": true,
                          "payment_url": "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
                          "order": {
                            "external_id": "mc-order-1",
                            "amount": "25.00",
                            "currency": "USD"
                          }
                        }
                        """;
                respond(exchange, 201, "application/json", json);
            } else {
                // H-3: untrusted Minecraft formatting codes & control chars inside all payment fields
                String json = """
                        {
                          "invoice_id": "inv_short_2",
                          "project_id": "prj_1",
                          "status": "paid",
                          "is_final": true,
                          "is_test": false,
                          "payment_url": "https://pay.paymos.io/i/inv_short_2",
                          "order": {
                            "external_id": "mc-order-2",
                            "amount": "10.50",
                            "currency": "USDT"
                          },
                          "payment": {
                            "currency": "USDT\\u00A7c\\n",
                            "network": "TON\\r",
                            "expected": "10.50\\u00A7l",
                            "paid": "10.50\\t",
                            "remaining": null,
                            "address": "UQAddr\\u00A74Injected\\nLine"
                          }
                        }
                        """;
                respond(exchange, 200, "application/json", json);
            }
        });

        try (PaymosClient client = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {
            PaymosClient.InvoiceResponse created = client.createInvoiceAsync(
                    new PaymosClient.CreateInvoiceRequest("prj_1", "25.00", "USD", "mc-order-1")
            ).join();
            assertEquals("inv_74BPZFhr9qy9Uz2fbRkdJX", created.invoiceId());
            assertEquals(PaymosConstants.InvoiceStatus.AWAITING_CLIENT, created.status());
            assertTrue(created.isTest());
            assertEquals("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
                    created.checkoutUrl().toString());

            String expectedPostAuth = PaymosSigner.authorizationHeader(
                    TEST_PAYMENT_KEY, TEST_SECRET, "1700000000", "POST", "/v1/invoices", "", seenPostBody.get());
            assertEquals(expectedPostAuth, seenPostAuth.get());

            PaymosClient.InvoiceResponse fetched = client.getInvoiceAsync("inv_short_2").join();
            assertEquals(PaymosConstants.InvoiceStatus.PAID, fetched.status());
            assertTrue(fetched.isFinal());
            assertEquals("https://pay.paymos.io/i/inv_short_2", fetched.checkoutUrl().toString());
            assertNotNull(fetched.payment());
            assertEquals("USDT", fetched.payment().currency());
            assertEquals("TON", fetched.payment().network());
            assertEquals("10.50", fetched.payment().expected());
            assertEquals("10.50", fetched.payment().paid());
            assertNull(fetched.payment().remaining(), "Null payment fields must stay null");
            assertFalse(fetched.payment().address().contains("\u00A7"));
            assertFalse(fetched.payment().address().contains("\n"));

            // H-1: dot segments rejected before making any network request
            CompletionException dotErr = assertThrows(CompletionException.class,
                    () -> client.getInvoiceAsync("..").join());
            assertEquals(400, ((PaymosClient.PaymosClientException) dotErr.getCause()).statusCode());
        }
    }

    @Test
    void unsafeCheckoutUrlFromServerFailsClosed() {
        server.createContext("/v1/invoices", exchange -> {
            String json = """
                    {
                      "invoice_id": "inv_evil",
                      "project_id": "prj_1",
                      "status": "awaiting_client",
                      "is_final": false,
                      "is_test": true,
                      "payment_url": "https://app.paymos.io/phish/inv_evil"
                    }
                    """;
            respond(exchange, 201, "application/json", json);
        });

        try (PaymosClient client = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {
            CompletionException ex = assertThrows(CompletionException.class, () ->
                    client.createInvoiceAsync(
                            new PaymosClient.CreateInvoiceRequest("prj_1", "10.00", "USD", "order-1")
                    ).join());
            PaymosClient.PaymosClientException cause = (PaymosClient.PaymosClientException) ex.getCause();
            assertEquals(502, cause.statusCode());
            assertEquals("unsafe_checkout_url", cause.problemDetails().code());
        }
    }

    @Test
    void redirectsAreNeverFollowed() {
        AtomicInteger redirectedTargetHits = new AtomicInteger();
        server.createContext("/v1/time", exchange -> {
            exchange.getResponseHeaders().add("Location", baseUrl + "/redirect-target");
            respond(exchange, 302, "text/plain", "redirecting");
        });
        server.createContext("/redirect-target", exchange -> {
            redirectedTargetHits.incrementAndGet();
            respond(exchange, 200, "application/json", "{\"server_time\":1700000000}");
        });

        try (PaymosClient client = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {
            CompletionException ex = assertThrows(CompletionException.class,
                    () -> client.getServerTimeAsync().join());
            PaymosClient.PaymosClientException cause = (PaymosClient.PaymosClientException) ex.getCause();
            assertEquals(302, cause.statusCode());
            assertEquals("unexpected_redirect", cause.problemDetails().code());
            assertEquals(0, redirectedTargetHits.get(), "HttpClient MUST NEVER follow redirects for signed requests");
        }
    }

    @Test
    void balancesRequirePayoutKeyAndInvoicesRequirePaymentKey() {
        server.createContext("/v1/balances", exchange ->
                respond(exchange, 200, "application/json",
                        "[{\"currency\":\"USDT\",\"available\":\"142.50\"},{\"currency\":\"XAUT\",\"available\":\"0.250000\"}]"));

        try (PaymosClient payClient = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES);
             PaymosClient payoutClient = testClient(TEST_PAYOUT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {

            CompletionException payErr = assertThrows(CompletionException.class,
                    () -> payClient.getBalancesAsync().join());
            assertEquals("payout_key_required",
                    ((PaymosClient.PaymosClientException) payErr.getCause()).problemDetails().code());

            CompletionException payoutErr = assertThrows(CompletionException.class,
                    () -> payoutClient.createInvoiceAsync(
                            new PaymosClient.CreateInvoiceRequest("prj_1", "10.00", "USD", "ord-1")).join());
            assertEquals("payment_key_required",
                    ((PaymosClient.PaymosClientException) payoutErr.getCause()).problemDetails().code());

            List<PaymosClient.BalanceEntry> balances = payoutClient.getBalancesAsync().join();
            assertEquals(2, balances.size());
            assertEquals("USDT", balances.get(0).currency());
            assertEquals("142.50", balances.get(0).available());
            assertEquals("XAUT", balances.get(1).currency());
            assertEquals("0.250000", balances.get(1).available());
        }
    }

    @Test
    void rfc9457ErrorsRedactSecretsAndNonJsonHtmlDoesNotLeak() {
        server.createContext("/v1/time", exchange -> {
            String body = "{\"type\":\"about:blank\",\"title\":\"Unauthorized\",\"status\":401,"
                    + "\"detail\":\"Invalid signature using " + TEST_SECRET + "\",\"code\":\"invalid_signature\"}";
            respond(exchange, 401, "application/problem+json", body);
        });
        server.createContext("/v1/balances", exchange ->
                respond(exchange, 502, "text/html", "<html><body>Internal upstream stack trace</body></html>"));

        try (PaymosClient payClient = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES);
             PaymosClient payoutClient = testClient(TEST_PAYOUT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {

            CompletionException ex401 = assertThrows(CompletionException.class,
                    () -> payClient.getServerTimeAsync().join());
            PaymosClient.PaymosClientException err401 = (PaymosClient.PaymosClientException) ex401.getCause();
            assertEquals(401, err401.statusCode());
            assertEquals("invalid_signature", err401.problemDetails().code());
            assertFalse(err401.problemDetails().toSafeSummary().contains(TEST_SECRET));
            assertTrue(err401.problemDetails().toSafeSummary().contains("[REDACTED]"));

            CompletionException ex502 = assertThrows(CompletionException.class,
                    () -> payoutClient.getBalancesAsync().join());
            PaymosClient.PaymosClientException err502 = (PaymosClient.PaymosClientException) ex502.getCause();
            assertEquals(502, err502.statusCode());
            assertFalse(err502.problemDetails().toSafeSummary().contains("stack trace"));
        }
    }

    @Test
    void retryRulesFollowContractForSafeGet5xxPost429AndNonRetryPut429() {
        AtomicInteger getAttempts = new AtomicInteger();
        server.createContext("/v1/time", exchange -> {
            if (getAttempts.incrementAndGet() == 1) {
                respond(exchange, 503, "application/problem+json",
                        "{\"status\":503,\"code\":\"unavailable\",\"detail\":\"Temporary outage\"}");
            } else {
                respond(exchange, 200, "application/json", "{\"server_time\":1700000000}");
            }
        });

        AtomicInteger post500Attempts = new AtomicInteger();
        AtomicInteger post429Attempts = new AtomicInteger();
        AtomicInteger put429Attempts = new AtomicInteger();
        server.createContext("/v1/invoices", exchange -> {
            if ("PUT".equals(exchange.getRequestMethod())) {
                put429Attempts.incrementAndGet();
                exchange.getResponseHeaders().add("Retry-After", "0");
                respond(exchange, 429, "application/problem+json",
                        "{\"status\":429,\"code\":\"rate_limit\",\"detail\":\"Rate limit\"}");
                return;
            }
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            if (body.contains("ord-429")) {
                if (post429Attempts.incrementAndGet() == 1) {
                    exchange.getResponseHeaders().add("Retry-After", "0");
                    respond(exchange, 429, "application/problem+json",
                            "{\"status\":429,\"code\":\"rate_limit\",\"detail\":\"Rate limit exceeded\"}");
                } else {
                    respond(exchange, 201, "application/json",
                            "{\"invoice_id\":\"inv_429_ok\",\"status\":\"awaiting_client\",\"is_final\":false,"
                                    + "\"is_test\":true,\"payment_url\":\"https://checkout.paymos.io/invoice/inv_429_ok\"}");
                }
                return;
            }
            post500Attempts.incrementAndGet();
            respond(exchange, 500, "application/problem+json",
                    "{\"status\":500,\"code\":\"server\",\"detail\":\"Internal error\"}");
        });

        try (PaymosClient client = testClient(TEST_PAYMENT_KEY, 2, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {
            PaymosClient.ServerTimeResponse time = client.getServerTimeAsync().join();
            assertEquals(1700000000L, time.serverTime());
            assertEquals(2, getAttempts.get());

            assertThrows(CompletionException.class, () -> client.createInvoiceAsync(
                    new PaymosClient.CreateInvoiceRequest("prj_1", "10.00", "USD", "ord-500")).join());
            assertEquals(1, post500Attempts.get(), "POST MUST NOT retry on HTTP 500");

            PaymosClient.InvoiceResponse retried = client.createInvoiceAsync(
                    new PaymosClient.CreateInvoiceRequest("prj_1", "10.00", "USD", "ord-429")).join();
            assertEquals("inv_429_ok", retried.invoiceId());
            assertEquals(2, post429Attempts.get(), "POST MUST retry on HTTP 429");

            // L-1: PUT 429 must NOT retry
            assertThrows(CompletionException.class,
                    () -> client.executeAsync("PUT", "/v1/invoices", "", "{}").join());
            assertEquals(1, put429Attempts.get(), "PUT MUST NOT retry on HTTP 429");
        }
    }

    @Test
    void oversizedDeclaredContentLengthAndChunkedResponseFailClosedWith502() {
        // M-3: declared Content-Length > maxBytes fails fast
        server.createContext("/v1/time", exchange -> {
            String large = "{\"padding\":\"" + "a".repeat(2500) + "\"}";
            respond(exchange, 200, "application/json", large);
        });

        // Chunked response exceeding maxBytes
        server.createContext("/v1/balances", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0); // chunked transfer encoding
            try (OutputStream out = exchange.getResponseBody()) {
                byte[] chunk = ("[" + "\"x\",".repeat(600) + "\"end\"]").getBytes(StandardCharsets.UTF_8);
                out.write(chunk);
                out.flush();
            } catch (IOException ignored) {
                // Client cancelled subscription mid-stream as expected.
            }
        });

        try (PaymosClient payClient = testClient(TEST_PAYMENT_KEY, 0, 1024);
             PaymosClient payoutClient = testClient(TEST_PAYOUT_KEY, 0, 1024)) {
            CompletionException ex = assertThrows(CompletionException.class,
                    () -> payClient.getServerTimeAsync().join());
            PaymosClient.PaymosClientException cause = (PaymosClient.PaymosClientException) ex.getCause();
            assertEquals(502, cause.statusCode());
            assertEquals("response_too_large", cause.problemDetails().code());

            CompletionException chunkedEx = assertThrows(CompletionException.class,
                    () -> payoutClient.getBalancesAsync().join());
            PaymosClient.PaymosClientException chunkedCause =
                    (PaymosClient.PaymosClientException) chunkedEx.getCause();
            assertEquals(502, chunkedCause.statusCode());
            assertEquals("response_too_large", chunkedCause.problemDetails().code());
        }
    }

    @Test
    void slowlorisBodyStallTimesOutWith504AndCloseAbortsInFlightWork() throws Exception {
        CountDownLatch slowBodyStarted = new CountDownLatch(1);
        CountDownLatch releaseServer = new CountDownLatch(1);

        server.createContext("/v1/time", exchange -> {
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, 0); // headers sent immediately, body stalls
            try (OutputStream out = exchange.getResponseBody()) {
                out.write("{\"server_time\":".getBytes(StandardCharsets.UTF_8));
                out.flush();
                slowBodyStarted.countDown();
                releaseServer.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException | IOException ignored) {
                // Expected on abort/timeout
            }
        });

        try {
            // M-3 + H-4: Slowloris timeout returns canonical 504 request_timeout
            try (PaymosClient fastTimeoutClient = new PaymosClient(
                    TEST_PAYMENT_KEY, TEST_SECRET, baseUrl, true, null, FIXED_CLOCK,
                    0, Duration.ofMillis(10), Duration.ofMillis(250), PaymosClient.DEFAULT_MAX_RESPONSE_BYTES)) {
                CompletionException ex = assertThrows(CompletionException.class,
                        () -> fastTimeoutClient.getServerTimeAsync().join());
                PaymosClient.PaymosClientException cause = (PaymosClient.PaymosClientException) ex.getCause();
                assertEquals(504, cause.statusCode());
                assertEquals("request_timeout", cause.problemDetails().code());
            }

            // M-2: close() aborts in-flight requests and rejects subsequent calls with 503 client_closed
            PaymosClient closingClient = testClient(TEST_PAYMENT_KEY, 0, PaymosClient.DEFAULT_MAX_RESPONSE_BYTES);
            CompletableFuture<PaymosClient.ServerTimeResponse> inflight = closingClient.getServerTimeAsync();
            assertTrue(slowBodyStarted.await(3, TimeUnit.SECONDS));
            closingClient.close();
            assertTrue(closingClient.isClosed());

            CompletionException inflightEx = assertThrows(CompletionException.class, inflight::join);
            PaymosClient.PaymosClientException inflightCause =
                    (PaymosClient.PaymosClientException) inflightEx.getCause();
            assertEquals(503, inflightCause.statusCode());
            assertEquals("client_closed", inflightCause.problemDetails().code());

            CompletionException afterCloseEx = assertThrows(CompletionException.class,
                    () -> closingClient.getServerTimeAsync().join());
            assertEquals("client_closed",
                    ((PaymosClient.PaymosClientException) afterCloseEx.getCause()).problemDetails().code());
        } finally {
            releaseServer.countDown();
        }
    }

    private PaymosClient testClient(String key, int maxRetries, int maxBytes) {
        return new PaymosClient(
                key,
                TEST_SECRET,
                baseUrl,
                true,
                null,
                FIXED_CLOCK,
                maxRetries,
                Duration.ofMillis(10),
                Duration.ofSeconds(5),
                maxBytes
        );
    }

    private static void respond(
            com.sun.net.httpserver.HttpExchange exchange,
            int status,
            String contentType,
            String body
    ) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
