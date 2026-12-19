package io.paymos.papermc.core;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Flow;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.SSLException;

/**
 * Pure Java 21 asynchronous Paymos Merchant API v1 HTTP client.
 *
 * <p>Designed for PaperMC 1.21+ main-thread safety: every operation returns a
 * {@link CompletableFuture} backed by {@link HttpClient#sendAsync} and non-blocking delayed
 * retries on a bounded daemon thread pool so the Minecraft server tick thread is never blocked.
 *
 * <p>Security invariants:
 * <ul>
 *   <li>HTTPS-only API base URL in production (default {@value PaymosConstants#API_BASE_URL})</li>
 *   <li>{@link HttpClient.Redirect#NEVER} so signed {@code Authorization} headers cannot follow redirects</li>
 *   <li>Strict 2 MiB streaming response body limit, declared {@code Content-Length} pre-check,
 *       and end-to-end timeout that aborts active response streams</li>
 *   <li>Strict checkout {@code payment_url} allowlisting ({@code https://checkout.paymos.io/invoice/{id}}
 *       or {@code https://pay.paymos.io/i/{id}})</li>
 *   <li>RFC 9457 {@link PaymosProblemDetails} error mapping with canonical HTTP statuses and zero
 *       raw exception leaks or secret exposure</li>
 * </ul>
 */
public final class PaymosClient implements AutoCloseable {

    /** Default maximum response body size (2 MiB). */
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

    /** Default per-request HTTP timeout (15 seconds). */
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(PaymosConstants.DEFAULT_TIMEOUT_SECONDS);

    /** Default retry count aligned with {@code contract.json}. */
    public static final int DEFAULT_MAX_RETRIES = 2;

    /** Default base retry delay aligned with {@code contract.json}. */
    public static final Duration DEFAULT_BASE_DELAY = Duration.ofMillis(150);

    private static final int MAX_HTTP_THREADS = 12;
    private static final Set<String> SAFE_RETRY_METHODS = Set.of("GET", "HEAD", "OPTIONS");
    private static final Set<String> RATE_LIMIT_RETRY_METHODS = Set.of("GET", "HEAD", "OPTIONS", "POST");
    private static final AtomicInteger THREAD_COUNTER = new AtomicInteger(1);

    /** Asynchronous transport abstraction for clean unit testing and real JDK {@link HttpClient} execution. */
    public interface AsyncTransport {
        CompletableFuture<RawResponse> sendAsync(
                String method,
                URI uri,
                Map<String, String> headers,
                byte[] body,
                Duration timeout,
                int maxResponseBytes
        );
    }

    /** Raw HTTP response payload and headers. */
    public record RawResponse(int statusCode, String body, Map<String, List<String>> headers) {
        public RawResponse {
            Objects.requireNonNull(body, "body");
            headers = headers == null ? Map.of() : Map.copyOf(headers);
        }
    }

    /** Parsed {@code GET /v1/time} response with clock skew against local UTC epoch seconds. */
    public record ServerTimeResponse(long serverTime, long localTime, long skewSeconds, long elapsedMillis) {
    }

    /** Request payload for {@code POST /v1/invoices}. */
    public record CreateInvoiceRequest(
            String projectId,
            String amount,
            String currency,
            String externalOrderId,
            String network
    ) {
        public CreateInvoiceRequest(String projectId, String amount, String currency, String externalOrderId) {
            this(projectId, amount, currency, externalOrderId, null);
        }
    }

    /** Parsed payment section of an invoice response, when present (all display strings sanitized). */
    public record InvoicePaymentInfo(
            String currency,
            String network,
            String expected,
            String paid,
            String remaining,
            String address
    ) {
    }

    /** Parsed invoice returned by {@code POST /v1/invoices} or {@code GET /v1/invoices/{id}}. */
    public record InvoiceResponse(
            String invoiceId,
            String projectId,
            String rawStatus,
            PaymosConstants.InvoiceStatus status,
            boolean isFinal,
            boolean isTest,
            URI checkoutUrl,
            String orderExternalId,
            String orderAmount,
            String orderCurrency,
            InvoicePaymentInfo payment,
            long elapsedMillis
    ) {
    }

    /** Parsed asset balance returned by {@code GET /v1/balances}. */
    public record BalanceEntry(String currency, String available) {
    }

    /** Exception raised on API or transport failures; always carries a safe {@link PaymosProblemDetails}. */
    public static final class PaymosClientException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final transient PaymosProblemDetails problemDetails;

        public PaymosClientException(PaymosProblemDetails problemDetails) {
            super(problemDetails.toSafeSummary());
            this.problemDetails = Objects.requireNonNull(problemDetails, "problemDetails");
        }

        public int statusCode() {
            return problemDetails.status();
        }

        public PaymosProblemDetails problemDetails() {
            return problemDetails;
        }
    }

    private static final class ResponseTooLargeException extends IOException {
        private static final long serialVersionUID = 1L;

        ResponseTooLargeException() {
            super("Response exceeded configured size bound.");
        }
    }

    private static final class ClientClosedException extends IOException {
        private static final long serialVersionUID = 1L;

        ClientClosedException() {
            super("Paymos client is closed.");
        }
    }

    private final String apiKey;
    private final String apiSecret;
    private final PaymosRedactor.KeyMetadata keyMetadata;
    private final String baseUrl;
    private final AsyncTransport transport;
    private final ExecutorService ownedExecutor;
    private final HttpClient ownedHttpClient;
    private final Clock clock;
    private final int maxRetries;
    private final Duration baseDelay;
    private final Duration timeout;
    private final int maxResponseBytes;
    private final AtomicBoolean closed = new AtomicBoolean(false);
    private final Set<CompletableFuture<?>> inFlight = ConcurrentHashMap.newKeySet();

    /**
     * Creates a production-hardened async client targeting {@code baseUrl} (HTTPS only, no redirects).
     */
    public PaymosClient(String apiKey, String apiSecret, String baseUrl, Duration timeout) {
        this(
                apiKey,
                apiSecret,
                baseUrl,
                false,
                null,
                Clock.systemUTC(),
                DEFAULT_MAX_RETRIES,
                DEFAULT_BASE_DELAY,
                timeout == null ? DEFAULT_TIMEOUT : timeout,
                DEFAULT_MAX_RESPONSE_BYTES
        );
    }

    /**
     * Creates an async client with explicit test/transport options.
     */
    public PaymosClient(
            String apiKey,
            String apiSecret,
            String baseUrl,
            boolean allowLoopbackHttp,
            AsyncTransport customTransport,
            Clock clock,
            int maxRetries,
            Duration baseDelay,
            Duration timeout,
            int maxResponseBytes
    ) {
        this.keyMetadata = PaymosRedactor.classifyApiKey(apiKey);
        PaymosRedactor.validateApiSecret(apiSecret);
        this.baseUrl = PaymosConstants.validateApiBaseUrl(baseUrl, allowLoopbackHttp);
        if (maxRetries < 0 || maxRetries > 5) {
            throw new IllegalArgumentException("maxRetries must be between 0 and 5.");
        }
        if (baseDelay == null || baseDelay.isNegative()) {
            throw new IllegalArgumentException("baseDelay must not be negative.");
        }
        if (timeout == null || timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive.");
        }
        if (maxResponseBytes < 1024 || maxResponseBytes > 16 * 1024 * 1024) {
            throw new IllegalArgumentException("maxResponseBytes must be between 1 KiB and 16 MiB.");
        }
        this.apiKey = apiKey;
        this.apiSecret = apiSecret;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.maxRetries = maxRetries;
        this.baseDelay = baseDelay;
        this.timeout = timeout;
        this.maxResponseBytes = maxResponseBytes;

        if (customTransport != null) {
            this.ownedExecutor = null;
            this.ownedHttpClient = null;
            this.transport = customTransport;
        } else {
            this.ownedExecutor = createDaemonExecutor();
            this.ownedHttpClient = HttpClient.newBuilder()
                    .followRedirects(HttpClient.Redirect.NEVER)
                    .connectTimeout(Duration.ofSeconds(Math.min(10L, Math.max(1L, timeout.toSeconds()))))
                    .executor(this.ownedExecutor)
                    .build();
            this.transport = createJdkTransport(this.ownedHttpClient);
        }
    }

    /** Returns validated key role, environment, and masked key display string. */
    public PaymosRedactor.KeyMetadata keyMetadata() {
        return keyMetadata;
    }

    /** Returns the validated normalized API base URL. */
    public String baseUrl() {
        return baseUrl;
    }

    /** Returns {@code true} after {@link #close()} has been invoked. */
    public boolean isClosed() {
        return closed.get();
    }

    /**
     * Calls signed {@code GET /v1/time} asynchronously and computes clock skew against local UTC time.
     */
    public CompletableFuture<ServerTimeResponse> getServerTimeAsync() {
        long startNanos = System.nanoTime();
        return executeAsync("GET", "/v1/time", "", null)
                .thenApply(resp -> {
                    Object parsed = tryParseJson(resp.body());
                    if (!(parsed instanceof Map<?, ?>)) {
                        throw new PaymosClientException(PaymosProblemDetails.localError(
                                502,
                                "invalid_response",
                                "Invalid Response",
                                "GET /v1/time did not return a valid JSON object."));
                    }
                    @SuppressWarnings("unchecked")
                    Map<String, Object> obj = (Map<String, Object>) parsed;
                    Long serverTime = PaymosJson.getLong(obj, "server_time");
                    if (serverTime == null || serverTime <= 0L) {
                        throw new PaymosClientException(PaymosProblemDetails.localError(
                                502,
                                "invalid_response",
                                "Invalid Response",
                                "GET /v1/time response is missing a positive server_time field."));
                    }
                    long localTime = clock.instant().getEpochSecond();
                    long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
                    return new ServerTimeResponse(serverTime, localTime, serverTime - localTime, elapsedMs);
                });
    }

    /**
     * Calls {@code POST /v1/invoices} asynchronously and validates the returned checkout {@code payment_url}.
     */
    public CompletableFuture<InvoiceResponse> createInvoiceAsync(CreateInvoiceRequest request) {
        Objects.requireNonNull(request, "request");
        if (closed.get()) {
            return failedClosedFuture();
        }
        if (keyMetadata.role() != PaymosRedactor.KeyRole.PAYMENT) {
            return CompletableFuture.failedFuture(new PaymosClientException(PaymosProblemDetails.localError(
                    403,
                    "payment_key_required",
                    "Payment Key Required",
                    "Creating invoices requires a Payment API key (pk_live_* or pk_test_*).")));
        }

        final String projectId;
        final String currency;
        final String amount;
        final String orderId;
        final String network;
        try {
            projectId = PaymosConstants.validateSafeIdentifier(request.projectId(), "Project ID");
            if (!PaymosConstants.isSupportedInvoiceCurrency(request.currency())) {
                throw new IllegalArgumentException("Unsupported Paymos currency.");
            }
            currency = request.currency().trim().toUpperCase(Locale.ROOT);
            amount = PaymosConstants.validateInvoiceAmount(request.amount(), currency);
            orderId = PaymosConstants.validateSafeIdentifier(request.externalOrderId(), "Order ID");
            if (request.network() != null && !request.network().isBlank()) {
                String normalizedNet = request.network().trim().toUpperCase(Locale.ROOT);
                if (!PaymosConstants.isDepositNetwork(normalizedNet)) {
                    throw new IllegalArgumentException("Unsupported Paymos deposit network: " + normalizedNet);
                }
                network = normalizedNet;
            } else {
                network = null;
            }
        } catch (IllegalArgumentException ex) {
            return CompletableFuture.failedFuture(new PaymosClientException(PaymosProblemDetails.localError(
                    400,
                    "validation",
                    "Invalid Invoice Input",
                    "Invalid invoice parameters supplied.")));
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("project_id", projectId);
        payload.put("amount", amount);
        payload.put("currency", currency);
        if (network != null) {
            payload.put("network", network);
        }
        payload.put("external_order_id", orderId);

        long startNanos = System.nanoTime();
        return executeAsync("POST", "/v1/invoices", "", PaymosJson.stringify(payload))
                .thenApply(resp -> parseInvoiceResponse(resp, startNanos, true));
    }

    /**
     * Calls {@code GET /v1/invoices/{id}} asynchronously and validates any returned {@code payment_url}.
     */
    public CompletableFuture<InvoiceResponse> getInvoiceAsync(String invoiceId) {
        if (closed.get()) {
            return failedClosedFuture();
        }
        if (keyMetadata.role() != PaymosRedactor.KeyRole.PAYMENT) {
            return CompletableFuture.failedFuture(new PaymosClientException(PaymosProblemDetails.localError(
                    403,
                    "payment_key_required",
                    "Payment Key Required",
                    "Reading invoice status requires a Payment API key (pk_live_* or pk_test_*).")));
        }
        final String encodedId;
        try {
            String safeId = PaymosConstants.validateSafeIdentifier(invoiceId, "Invoice ID");
            encodedId = PaymosSigner.encodePathSegment(safeId);
        } catch (IllegalArgumentException ex) {
            return CompletableFuture.failedFuture(new PaymosClientException(PaymosProblemDetails.localError(
                    400,
                    "validation",
                    "Invalid Invoice ID",
                    "Invoice ID must contain 1-128 safe identifier characters.")));
        }

        long startNanos = System.nanoTime();
        return executeAsync("GET", "/v1/invoices/" + encodedId, "", null)
                .thenApply(resp -> parseInvoiceResponse(resp, startNanos, false));
    }

    /**
     * Calls {@code GET /v1/balances} asynchronously. Requires a Payout API key ({@code rk_live_*} or {@code rk_test_*}).
     */
    public CompletableFuture<List<BalanceEntry>> getBalancesAsync() {
        if (closed.get()) {
            return failedClosedFuture();
        }
        if (keyMetadata.role() != PaymosRedactor.KeyRole.PAYOUT) {
            return CompletableFuture.failedFuture(new PaymosClientException(PaymosProblemDetails.localError(
                    403,
                    "payout_key_required",
                    "Payout Key Required",
                    "Reading balances requires a Payout API key (rk_live_* or rk_test_*).")));
        }

        return executeAsync("GET", "/v1/balances", "", null)
                .thenApply(resp -> {
                    Object parsed = tryParseJson(resp.body());
                    if (!(parsed instanceof List<?> list)) {
                        throw new PaymosClientException(PaymosProblemDetails.localError(
                                502,
                                "invalid_response",
                                "Invalid Response",
                                "GET /v1/balances did not return a JSON array."));
                    }
                    List<BalanceEntry> entries = new ArrayList<>(list.size());
                    for (Object item : list) {
                        if (item instanceof Map<?, ?>) {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> obj = (Map<String, Object>) item;
                            String currency = PaymosJson.getString(obj, "currency");
                            String available = PaymosJson.getString(obj, "available");
                            if (currency != null && available != null) {
                                entries.add(new BalanceEntry(
                                        PaymosRedactor.sanitizeForDisplay(currency, apiSecret),
                                        PaymosRedactor.sanitizeForDisplay(available, apiSecret)
                                ));
                            }
                        }
                    }
                    return List.copyOf(entries);
                });
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        for (CompletableFuture<?> future : inFlight) {
            future.cancel(true);
        }
        inFlight.clear();
        if (ownedHttpClient != null) {
            ownedHttpClient.shutdownNow();
        }
        if (ownedExecutor != null) {
            ownedExecutor.shutdownNow();
        }
    }

    CompletableFuture<RawResponse> executeAsync(String method, String path, String query, String jsonBody) {
        if (closed.get()) {
            return failedClosedFuture();
        }
        String upperMethod = method.toUpperCase(Locale.ROOT);
        String safeQuery = query == null ? "" : query;
        byte[] bodyBytes = (jsonBody == null || jsonBody.isEmpty())
                ? new byte[0]
                : jsonBody.getBytes(StandardCharsets.UTF_8);
        return executeAttempt(upperMethod, path, safeQuery, bodyBytes, 0);
    }

    private CompletableFuture<RawResponse> executeAttempt(
            String upperMethod,
            String path,
            String safeQuery,
            byte[] bodyBytes,
            int attempt
    ) {
        if (closed.get()) {
            return failedClosedFuture();
        }

        String timestamp = Long.toString(clock.instant().getEpochSecond());
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(PaymosConstants.AUTHORIZATION_HEADER, PaymosSigner.authorizationHeader(
                apiKey, apiSecret, timestamp, upperMethod, path, safeQuery, bodyBytes));
        headers.put(PaymosConstants.REQUEST_TIMESTAMP_HEADER, timestamp);
        headers.put("Accept", "application/json");
        headers.put("User-Agent", PaymosConstants.USER_AGENT);
        if (bodyBytes.length > 0) {
            headers.put("Content-Type", "application/json");
        }

        URI requestUri = URI.create(baseUrl + path + safeQuery);
        CompletableFuture<RawResponse> transportFuture =
                transport.sendAsync(upperMethod, requestUri, headers, bodyBytes, timeout, maxResponseBytes);
        inFlight.add(transportFuture);
        if (closed.get()) {
            transportFuture.cancel(true);
            inFlight.remove(transportFuture);
            return failedClosedFuture();
        }

        return transportFuture
                .whenComplete((ignoredResp, ignoredErr) -> inFlight.remove(transportFuture))
                .handle((rawResponse, throwable) -> new AttemptOutcome(rawResponse, throwable))
                .thenCompose(outcome -> {
                    if (closed.get()) {
                        return failedClosedFuture();
                    }
                    if (outcome.throwable() != null) {
                        Throwable root = unwrap(outcome.throwable());
                        if (attempt < maxRetries
                                && SAFE_RETRY_METHODS.contains(upperMethod)
                                && isRetryableTransportError(root)) {
                            return scheduleRetry(upperMethod, path, safeQuery, bodyBytes, attempt + 1, backoffDelay(attempt));
                        }
                        return CompletableFuture.failedFuture(mapTransportFailure(root));
                    }

                    RawResponse response = outcome.response();
                    int status = response.statusCode();

                    if (status >= 300 && status < 400) {
                        return CompletableFuture.failedFuture(new PaymosClientException(
                                PaymosProblemDetails.localError(
                                        status,
                                        "unexpected_redirect",
                                        "Unexpected Redirect",
                                        "Paymos API returned an HTTP redirect; redirects are disabled for signed requests.")));
                    }

                    boolean retry429 = status == 429 && RATE_LIMIT_RETRY_METHODS.contains(upperMethod);
                    boolean retry5xx = status >= 500 && status <= 599 && SAFE_RETRY_METHODS.contains(upperMethod);
                    if (attempt < maxRetries && (retry429 || retry5xx)) {
                        Duration delay = resolveRetryDelay(response.headers(), attempt);
                        return scheduleRetry(upperMethod, path, safeQuery, bodyBytes, attempt + 1, delay);
                    }

                    if (status < 200 || status >= 300) {
                        // Only redact error response bodies before parsing RFC 9457 Problem Details.
                        String redactedBody = PaymosRedactor.redact(response.body(), apiSecret);
                        Object parsed = tryParseJson(redactedBody);
                        PaymosProblemDetails problem = PaymosProblemDetails.parse(status, parsed, apiSecret);
                        return CompletableFuture.failedFuture(new PaymosClientException(problem));
                    }

                    // 2xx JSON responses are parsed pristine; displayed fields are sanitized individually.
                    return CompletableFuture.completedFuture(response);
                });
    }

    private record AttemptOutcome(RawResponse response, Throwable throwable) {
    }

    private CompletableFuture<RawResponse> scheduleRetry(
            String upperMethod,
            String path,
            String safeQuery,
            byte[] bodyBytes,
            int nextAttempt,
            Duration delay
    ) {
        if (closed.get()) {
            return failedClosedFuture();
        }
        if (delay == null || delay.isZero() || delay.isNegative()) {
            return executeAttempt(upperMethod, path, safeQuery, bodyBytes, nextAttempt);
        }
        Executor delayed = ownedExecutor != null
                ? CompletableFuture.delayedExecutor(delay.toMillis(), TimeUnit.MILLISECONDS, ownedExecutor)
                : CompletableFuture.delayedExecutor(delay.toMillis(), TimeUnit.MILLISECONDS);
        CompletableFuture<Boolean> waitFuture = CompletableFuture.supplyAsync(() -> Boolean.TRUE, delayed);
        inFlight.add(waitFuture);
        if (closed.get()) {
            waitFuture.cancel(true);
            inFlight.remove(waitFuture);
            return failedClosedFuture();
        }
        return waitFuture
                .whenComplete((ignored, err) -> inFlight.remove(waitFuture))
                .handle((ok, err) -> err)
                .thenCompose(err -> {
                    if (closed.get() || err != null) {
                        return failedClosedFuture();
                    }
                    return executeAttempt(upperMethod, path, safeQuery, bodyBytes, nextAttempt);
                });
    }

    private InvoiceResponse parseInvoiceResponse(RawResponse response, long startNanos, boolean requireCheckoutUrl) {
        Object parsed = tryParseJson(response.body());
        if (!(parsed instanceof Map<?, ?>)) {
            throw new PaymosClientException(PaymosProblemDetails.localError(
                    502,
                    "invalid_response",
                    "Invalid Response",
                    "Paymos invoice endpoint did not return a JSON object."));
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) parsed;

        String invoiceId = PaymosJson.getString(obj, "invoice_id");
        if (invoiceId == null || invoiceId.isBlank()) {
            throw new PaymosClientException(PaymosProblemDetails.localError(
                    502,
                    "invalid_response",
                    "Invalid Response",
                    "Paymos invoice response is missing invoice_id."));
        }
        String projectId = PaymosJson.getString(obj, "project_id");
        String rawStatus = PaymosJson.getString(obj, "status");
        PaymosConstants.InvoiceStatus statusEnum = PaymosConstants.InvoiceStatus.fromWireValue(rawStatus);
        boolean isFinal = Boolean.TRUE.equals(PaymosJson.getBoolean(obj, "is_final"));
        boolean isTest = Boolean.TRUE.equals(PaymosJson.getBoolean(obj, "is_test"));

        String rawPaymentUrl = PaymosJson.getString(obj, "payment_url");
        URI validatedCheckoutUrl = null;
        if (rawPaymentUrl != null && !rawPaymentUrl.isBlank()) {
            try {
                validatedCheckoutUrl = PaymosConstants.validateCheckoutUrl(rawPaymentUrl);
            } catch (IllegalArgumentException ex) {
                throw new PaymosClientException(PaymosProblemDetails.localError(
                        502,
                        "unsafe_checkout_url",
                        "Unsafe Checkout URL",
                        "Paymos API response returned a checkout payment_url outside the allowed checkout.paymos.io / pay.paymos.io routes."));
            }
        } else if (requireCheckoutUrl) {
            throw new PaymosClientException(PaymosProblemDetails.localError(
                    502,
                    "invalid_response",
                    "Missing Checkout URL",
                    "Paymos create-invoice response did not include a payment_url."));
        }

        Map<String, Object> orderObj = PaymosJson.getObject(obj, "order");
        String orderExternalId = orderObj == null ? null : PaymosJson.getString(orderObj, "external_id");
        String orderAmount = orderObj == null ? null : PaymosJson.getString(orderObj, "amount");
        String orderCurrency = orderObj == null ? null : PaymosJson.getString(orderObj, "currency");

        Map<String, Object> paymentObj = PaymosJson.getObject(obj, "payment");
        InvoicePaymentInfo paymentInfo = null;
        if (paymentObj != null) {
            paymentInfo = new InvoicePaymentInfo(
                    sanitizeNullable(PaymosJson.getString(paymentObj, "currency")),
                    sanitizeNullable(PaymosJson.getString(paymentObj, "network")),
                    sanitizeNullable(PaymosJson.getString(paymentObj, "expected")),
                    sanitizeNullable(PaymosJson.getString(paymentObj, "paid")),
                    sanitizeNullable(PaymosJson.getString(paymentObj, "remaining")),
                    sanitizeNullable(PaymosJson.getString(paymentObj, "address"))
            );
        }

        long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        return new InvoiceResponse(
                PaymosRedactor.sanitizeForDisplay(invoiceId, apiSecret),
                sanitizeNullable(projectId),
                rawStatus == null ? "unknown" : PaymosRedactor.sanitizeForDisplay(rawStatus, apiSecret),
                statusEnum,
                isFinal,
                isTest,
                validatedCheckoutUrl,
                sanitizeNullable(orderExternalId),
                sanitizeNullable(orderAmount),
                sanitizeNullable(orderCurrency),
                paymentInfo,
                elapsedMs
        );
    }

    private String sanitizeNullable(String value) {
        return value == null ? null : PaymosRedactor.sanitizeForDisplay(value, apiSecret);
    }

    private static <T> CompletableFuture<T> failedClosedFuture() {
        return CompletableFuture.failedFuture(new PaymosClientException(PaymosProblemDetails.localError(
                503,
                "client_closed",
                "Client Closed",
                "Paymos API client has been closed.")));
    }

    private static ExecutorService createDaemonExecutor() {
        ClassLoader systemCl = ClassLoader.getSystemClassLoader();
        ThreadPoolExecutor executor = new ThreadPoolExecutor(
                MAX_HTTP_THREADS,
                MAX_HTTP_THREADS,
                30L,
                TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(),
                runnable -> {
                    Thread t = new Thread(runnable, "paymos-http-" + THREAD_COUNTER.getAndIncrement());
                    t.setDaemon(true);
                    t.setContextClassLoader(systemCl);
                    return t;
                }
        );
        executor.allowCoreThreadTimeOut(true);
        return executor;
    }

    private static AsyncTransport createJdkTransport(HttpClient client) {
        return (method, uri, headers, body, requestTimeout, maxBytes) -> {
            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(uri).timeout(requestTimeout);
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                reqBuilder.header(entry.getKey(), entry.getValue());
            }
            HttpRequest.BodyPublisher publisher = body.length == 0
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofByteArray(body);
            reqBuilder.method(method, publisher);

            AtomicReference<BoundedUtf8BodySubscriber> activeSub = new AtomicReference<>();
            AtomicBoolean cancelled = new AtomicBoolean(false);

            CompletableFuture<HttpResponse<String>> httpFuture = client.sendAsync(reqBuilder.build(), info -> {
                OptionalLong contentLength = info.headers().firstValueAsLong("Content-Length");
                boolean declaredTooLarge = contentLength.isPresent() && contentLength.getAsLong() > maxBytes;
                BoundedUtf8BodySubscriber sub = new BoundedUtf8BodySubscriber(maxBytes, declaredTooLarge);
                activeSub.set(sub);
                if (cancelled.get()) {
                    sub.abort();
                }
                return sub;
            });

            CompletableFuture<RawResponse> timed = httpFuture
                    .thenApply(resp -> new RawResponse(resp.statusCode(), resp.body(), resp.headers().map()))
                    .orTimeout(requestTimeout.toMillis(), TimeUnit.MILLISECONDS);

            timed.whenComplete((ignoredResp, err) -> {
                if (err != null) {
                    cancelled.set(true);
                    BoundedUtf8BodySubscriber sub = activeSub.get();
                    if (sub != null) {
                        sub.abort();
                    }
                    httpFuture.cancel(true);
                }
            });

            return timed;
        };
    }

    private static final class BoundedUtf8BodySubscriber implements HttpResponse.BodySubscriber<String> {
        private final int maxBytes;
        private final boolean failOnSubscribeTooLarge;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<String> result = new CompletableFuture<>();
        private final AtomicReference<Flow.Subscription> subscriptionRef = new AtomicReference<>();
        private final AtomicBoolean aborted = new AtomicBoolean(false);
        private int totalBytes;

        BoundedUtf8BodySubscriber(int maxBytes, boolean failOnSubscribeTooLarge) {
            this.maxBytes = maxBytes;
            this.failOnSubscribeTooLarge = failOnSubscribeTooLarge;
        }

        void abort() {
            if (aborted.compareAndSet(false, true)) {
                Flow.Subscription sub = subscriptionRef.getAndSet(null);
                if (sub != null) {
                    sub.cancel();
                }
                result.cancel(true);
            }
        }

        @Override
        public CompletionStage<String> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            if (failOnSubscribeTooLarge) {
                aborted.set(true);
                subscription.cancel();
                result.completeExceptionally(new ResponseTooLargeException());
                return;
            }
            if (aborted.get()) {
                subscription.cancel();
                return;
            }
            subscriptionRef.set(subscription);
            if (aborted.get()) {
                Flow.Subscription sub = subscriptionRef.getAndSet(null);
                if (sub != null) {
                    sub.cancel();
                }
                return;
            }
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (aborted.get() || result.isDone()) {
                return;
            }
            for (ByteBuffer buf : items) {
                int remaining = buf.remaining();
                if (remaining == 0) {
                    continue;
                }
                if (totalBytes > maxBytes - remaining) {
                    aborted.set(true);
                    Flow.Subscription sub = subscriptionRef.getAndSet(null);
                    if (sub != null) {
                        sub.cancel();
                    }
                    result.completeExceptionally(new ResponseTooLargeException());
                    return;
                }
                byte[] bytes = new byte[remaining];
                buf.get(bytes);
                buffer.write(bytes, 0, remaining);
                totalBytes += remaining;
            }
        }

        @Override
        public void onError(Throwable throwable) {
            subscriptionRef.set(null);
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            subscriptionRef.set(null);
            if (!result.isDone()) {
                result.complete(buffer.toString(StandardCharsets.UTF_8));
            }
        }
    }

    private static Object tryParseJson(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            return PaymosJson.parse(body);
        } catch (PaymosJson.JsonException ignored) {
            return null;
        }
    }

    private static Throwable unwrap(Throwable throwable) {
        Throwable current = throwable;
        while ((current instanceof CompletionException || current instanceof ExecutionException)
                && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    private boolean isRetryableTransportError(Throwable root) {
        return !closed.get()
                && !(root instanceof ResponseTooLargeException)
                && !(root instanceof ClientClosedException)
                && !(root instanceof CancellationException)
                && !(root instanceof PaymosClientException)
                && !(root instanceof SSLException);
    }

    private PaymosClientException mapTransportFailure(Throwable root) {
        if (root instanceof PaymosClientException clientEx) {
            return clientEx;
        }
        if (closed.get() || root instanceof ClientClosedException || root instanceof CancellationException) {
            return new PaymosClientException(PaymosProblemDetails.localError(
                    503,
                    "client_closed",
                    "Client Closed",
                    "Paymos API request was cancelled because the client closed."));
        }
        if (root instanceof ResponseTooLargeException) {
            return new PaymosClientException(PaymosProblemDetails.localError(
                    502,
                    "response_too_large",
                    "Response Too Large",
                    "Paymos API response exceeded the maximum permitted byte limit."));
        }
        if (root instanceof HttpTimeoutException || root instanceof TimeoutException) {
            return new PaymosClientException(PaymosProblemDetails.localError(
                    504,
                    "request_timeout",
                    "Request Timed Out",
                    "The request to Paymos API timed out before completing."));
        }
        if (root instanceof SSLException) {
            return new PaymosClientException(PaymosProblemDetails.localError(
                    502,
                    "tls_error",
                    "TLS Verification Failed",
                    "TLS handshake or certificate verification failed while connecting to Paymos."));
        }
        if (root instanceof ConnectException) {
            return new PaymosClientException(PaymosProblemDetails.localError(
                    502,
                    "connection_failed",
                    "Connection Failed",
                    "Could not establish a network connection to the Paymos API."));
        }
        return new PaymosClientException(PaymosProblemDetails.localError(
                502,
                "network_error",
                "Network Transport Error",
                "A network transport error occurred while contacting the Paymos API."));
    }

    private Duration resolveRetryDelay(Map<String, List<String>> headers, int attempt) {
        String retryAfter = null;
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if ("Retry-After".equalsIgnoreCase(entry.getKey())
                    && entry.getValue() != null && !entry.getValue().isEmpty()) {
                retryAfter = entry.getValue().get(0);
                break;
            }
        }
        if (retryAfter != null && !retryAfter.isBlank()) {
            try {
                long secs = Long.parseLong(retryAfter.trim());
                if (secs >= 0L) {
                    return Duration.ofSeconds(Math.min(secs, 30L));
                }
            } catch (NumberFormatException ignored) {
                try {
                    Duration delta = Duration.between(
                            clock.instant(),
                            ZonedDateTime.parse(retryAfter.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant());
                    if (!delta.isNegative()) {
                        return delta.compareTo(Duration.ofSeconds(30)) > 0 ? Duration.ofSeconds(30) : delta;
                    }
                    return Duration.ZERO;
                } catch (DateTimeParseException ignoredDate) {
                    // Fall through to exponential backoff
                }
            }
        }
        return backoffDelay(attempt);
    }

    private Duration backoffDelay(int attempt) {
        return baseDelay.multipliedBy(1L << attempt);
    }
}
