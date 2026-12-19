package io.paymos.papermc.core;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * RFC 9457 Problem Details representation for Paymos Merchant API errors and local transport
 * diagnostics, ensuring zero raw Java exception leaks to Minecraft chat or server logs.
 */
public record PaymosProblemDetails(
        String type,
        String title,
        int status,
        String detail,
        String code,
        String field,
        List<FieldError> errors
) {

    /** Canonical Paymos error documentation base URL. */
    public static final String ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes";

    /** Maximum number of field errors parsed from an RFC 9457 {@code errors} array. */
    public static final int MAX_FIELD_ERRORS = 50;

    private static final Pattern VALID_CODE_PATTERN = Pattern.compile("\\A[a-z0-9_.-]{1,64}\\z");

    public PaymosProblemDetails {
        if (status < 100 || status > 599) {
            throw new IllegalArgumentException("HTTP status must be between 100 and 599.");
        }
        if (code != null && !isValidCode(code)) {
            throw new IllegalArgumentException("Problem code must match [a-z0-9_.-]{1,64}.");
        }
        errors = errors == null ? List.of() : List.copyOf(errors);
    }

    /** Individual field validation failure item inside an RFC 9457 {@code errors} array. */
    public record FieldError(String code, String field, String message) {
        public FieldError {
            if (!isValidCode(code)) {
                throw new IllegalArgumentException("FieldError code must match [a-z0-9_.-]{1,64}.");
            }
        }
    }

    /** Returns {@code true} iff {@code code} strictly matches {@code [a-z0-9_.-]{1,64}}. */
    public static boolean isValidCode(String code) {
        return code != null && VALID_CODE_PATTERN.matcher(code).matches();
    }

    /** Returns the canonical RFC 9457 problem type URI for a validated wire error code. */
    public static String typeUri(String code) {
        if (code == null) {
            return ERROR_CODES_DOCS_URL;
        }
        String trimmed = code.trim();
        if (!isValidCode(trimmed)) {
            return ERROR_CODES_DOCS_URL;
        }
        return ERROR_CODES_DOCS_URL + "#" + trimmed;
    }

    /** Maps standard Paymos HTTP status codes to canonical contract error categories. */
    public static String defaultCodeForStatus(int httpStatus) {
        return switch (httpStatus) {
            case 400 -> "validation";
            case 401 -> "authentication";
            case 403 -> "permission";
            case 404 -> "not_found";
            case 409 -> "conflict";
            case 410 -> "gone";
            case 429 -> "rate_limit";
            case 500 -> "server";
            case 503 -> "unavailable";
            case 504 -> "request_timeout";
            default -> httpStatus >= 300 && httpStatus < 400 ? "unexpected_redirect" : "api_error";
        };
    }

    /** Maps standard HTTP status codes to safe human-readable titles. */
    public static String defaultTitleForStatus(int httpStatus) {
        return switch (httpStatus) {
            case 400 -> "Bad Request";
            case 401 -> "Authentication Failed";
            case 403 -> "Permission Denied";
            case 404 -> "Not Found";
            case 409 -> "Conflict";
            case 410 -> "Gone";
            case 429 -> "Rate Limit Exceeded";
            case 500 -> "Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> httpStatus >= 300 && httpStatus < 400 ? "Unexpected Redirect" : "Paymos API Error";
        };
    }

    /**
     * Builds a safe RFC 9457 Problem Details object from a parsed JSON response body (if present)
     * or falls back to status-based canonical codes without leaking raw HTML, untrusted type URIs,
     * or secret material.
     */
    public static PaymosProblemDetails parse(int httpStatus, Object parsedJson, String... activeSecrets) {
        int baseStatus = (httpStatus >= 100 && httpStatus <= 599) ? httpStatus : 502;
        if (parsedJson instanceof Map<?, ?>) {
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) parsedJson;
            String rawType = PaymosJson.getString(map, "type");
            String rawTitle = PaymosJson.getString(map, "title");
            Long problemStatus = PaymosJson.getLong(map, "status");
            String rawDetail = PaymosJson.getString(map, "detail");
            String rawCode = PaymosJson.getString(map, "code");
            String rawField = PaymosJson.getString(map, "field");

            if (rawType != null || rawTitle != null || rawDetail != null || rawCode != null) {
                // Only adopt problemStatus when in valid HTTP error range 400..599 (reject 200 or out-of-range Longs).
                int resolvedStatus = (problemStatus != null && problemStatus >= 400L && problemStatus <= 599L)
                        ? problemStatus.intValue()
                        : baseStatus;
                String candidateCode = rawCode == null ? "" : rawCode.trim();
                String code = isValidCode(candidateCode) ? candidateCode : defaultCodeForStatus(resolvedStatus);
                String title = rawTitle != null && !rawTitle.isBlank()
                        ? PaymosRedactor.sanitizeForDisplay(rawTitle, activeSecrets)
                        : defaultTitleForStatus(resolvedStatus);
                String detail = rawDetail != null && !rawDetail.isBlank()
                        ? truncate(PaymosRedactor.sanitizeForDisplay(rawDetail, activeSecrets), 240)
                        : title;
                String field = rawField != null && !rawField.isBlank()
                        ? PaymosRedactor.sanitizeForDisplay(rawField, activeSecrets)
                        : null;
                String type = resolveSafeType(rawType, code);

                List<FieldError> fieldErrors = new ArrayList<>();
                List<Object> rawErrors = PaymosJson.getArray(map, "errors");
                if (rawErrors != null) {
                    for (Object item : rawErrors) {
                        if (fieldErrors.size() >= MAX_FIELD_ERRORS) {
                            break;
                        }
                        if (item instanceof Map<?, ?>) {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> errObj = (Map<String, Object>) item;
                            String rawErrCode = PaymosJson.getString(errObj, "code");
                            String eField = PaymosJson.getString(errObj, "field");
                            String eMsg = PaymosJson.getString(errObj, "message");
                            if (rawErrCode != null && eMsg != null) {
                                String trimmedErrCode = rawErrCode.trim();
                                String safeErrCode = isValidCode(trimmedErrCode)
                                        ? trimmedErrCode
                                        : defaultCodeForStatus(resolvedStatus);
                                fieldErrors.add(new FieldError(
                                        safeErrCode,
                                        eField == null ? null : PaymosRedactor.sanitizeForDisplay(eField, activeSecrets),
                                        truncate(PaymosRedactor.sanitizeForDisplay(eMsg, activeSecrets), 160)
                                ));
                            }
                        }
                    }
                }
                return new PaymosProblemDetails(type, title, resolvedStatus, detail, code, field, fieldErrors);
            }
        }
        String fallbackCode = defaultCodeForStatus(baseStatus);
        String fallbackTitle = defaultTitleForStatus(baseStatus);
        return new PaymosProblemDetails(
                typeUri(fallbackCode),
                fallbackTitle,
                baseStatus,
                "Paymos API returned HTTP " + baseStatus + " (" + fallbackTitle + ").",
                fallbackCode,
                null,
                List.of()
        );
    }

    /** Creates a safe client-side/transport RFC 9457 Problem Details without leaking raw Java exceptions. */
    public static PaymosProblemDetails localError(int status, String code, String title, String detail) {
        if (status < 100 || status > 599) {
            throw new IllegalArgumentException("HTTP status must be between 100 and 599.");
        }
        String candidateCode = code == null ? "" : code.trim();
        String safeCode = isValidCode(candidateCode) ? candidateCode : defaultCodeForStatus(status);
        String safeTitle = title == null || title.isBlank()
                ? defaultTitleForStatus(status)
                : PaymosRedactor.sanitizeForDisplay(title);
        String safeDetail = detail == null || detail.isBlank()
                ? safeTitle
                : truncate(PaymosRedactor.sanitizeForDisplay(detail), 240);
        return new PaymosProblemDetails(typeUri(safeCode), safeTitle, status, safeDetail, safeCode, null, List.of());
    }

    /**
     * Formats a concise, secret-free summary suitable for Minecraft operator chat or server console logs.
     */
    public String toSafeSummary() {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP ").append(status).append(' ');
        if (code != null && !code.isBlank()) {
            sb.append('[').append(code).append("] ");
        }
        if (detail != null && !detail.isBlank()) {
            sb.append(detail);
        } else if (title != null && !title.isBlank()) {
            sb.append(title);
        } else {
            sb.append("Request failed.");
        }
        if (field != null && !field.isBlank()) {
            sb.append(" (field: ").append(field).append(')');
        } else if (!errors.isEmpty()) {
            FieldError first = errors.get(0);
            sb.append(" (");
            if (first.field() != null && !first.field().isBlank()) {
                sb.append(first.field()).append(": ");
            }
            sb.append(first.message()).append(')');
        }
        return sb.toString();
    }

    private static String resolveSafeType(String rawType, String safeCode) {
        if (rawType == null || rawType.isBlank()) {
            return typeUri(safeCode);
        }
        String trimmed = rawType.trim();
        if ("about:blank".equals(trimmed)) {
            return "about:blank";
        }
        String prefix = ERROR_CODES_DOCS_URL + "#";
        if (trimmed.startsWith(prefix)) {
            String fragment = trimmed.substring(prefix.length());
            if (isValidCode(fragment)) {
                return prefix + fragment;
            }
        }
        return typeUri(safeCode);
    }

    private static String truncate(String value, int maxLen) {
        if (value.length() <= maxLen) {
            return value;
        }
        return value.substring(0, maxLen) + "...";
    }
}
