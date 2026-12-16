package io.floci.az.services.appconfig;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.core.auth.TokenTenantHint;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.cloud.CloudSuffix;
import io.floci.az.services.authorization.RoleAssignmentEvaluator;
import io.floci.az.services.entra.TokenValidator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@code parity-overrides.strict-app-config-keys} for the App Configuration data plane: a request is served only when
 * one of the store's access keys signed it with the HMAC-SHA256 scheme, or when it carries a Bearer token this
 * emulator's Entra issued for App Configuration and the store's tenant.
 *
 * <p>The HMAC scheme and every refusal it answers are Learn's "Azure App Configuration REST API - HMAC
 * authentication": {@code 401} with {@code WWW-Authenticate: HMAC-SHA256 error="invalid_token" error_description=...,
 * Bearer}, or {@code HMAC-SHA256, Bearer} alone when no HMAC or Bearer authorization is sent; "HMAC authorization"
 * gives {@code 403} for a write signed with a read-only key. The Bearer refusals are those of "Microsoft Entra REST
 * API - authentication". Learn shows no body for any of them, so none is sent. The {@code x-ms-content-sha256} value is
 * checked as a signed header, not against the body: Learn names no refusal for a body that does not match it.
 *
 * <p>A token is accepted for {@code https://appconfig.azure.com} or {@code https://azconfig.io} in the public cloud
 * (and their national counterparts), the audiences Learn and the SDKs ask for.
 *
 * <p>With {@code parity-overrides.strict-data-roles}, a token's principal must also hold a role at the store or a
 * scope above it whose data actions cover the request, as Learn's "Authorization in Azure App Configuration" (Microsoft
 * Entra ID) lists them: {@code keyValues/read}, {@code keyValues/write}, {@code keyValues/delete},
 * {@code snapshots/read}, {@code snapshots/write} and {@code snapshots/archive/action}, which App Configuration Data
 * Reader ({@code *}{@code /read}) and Data Owner ({@code *}{@code /read}, {@code write}, {@code delete},
 * {@code action}) grant. The refusal is that page's {@code 403 Forbidden}, which shows no body, so none is sent.
 * Learn names no action for a lock, which changes a key-value: it is {@code keyValues/write} here.
 */
@ApplicationScoped
public class AppConfigAccess {

    private static final Logger LOG = Logger.getLogger(AppConfigAccess.class);

    static final String CHALLENGE = "HMAC-SHA256, Bearer";
    private static final String HMAC_SCHEME = "HMAC-SHA256 ";
    private static final String BEARER_SCHEME = "Bearer ";
    private static final Duration DATE_WINDOW = Duration.ofMinutes(15);
    /**
     * The dates the request may carry: RFC 1123, as Learn's sample and the Java SDK send it, and
     * {@code %b, %d %Y %H:%M:%S.%f GMT}, as azure-appconfiguration (Python) sends it and Azure serves.
     */
    private static final List<DateTimeFormatter> DATE_FORMATS = List.of(DateTimeFormatter.RFC_1123_DATE_TIME,
            new DateTimeFormatterBuilder().appendPattern("MMM, dd yyyy HH:mm:ss")
                    .optionalStart().appendFraction(ChronoField.NANO_OF_SECOND, 0, 9, true).optionalEnd()
                    .appendLiteral(" GMT").toFormatter(Locale.US).withZone(ZoneOffset.UTC));
    private static final List<String> REQUIRED_PARAMETERS = List.of("Credential", "SignedHeaders", "Signature");
    private static final Set<String> READS = Set.of("GET", "HEAD");
    private static final String DATA_ACTION_PREFIX = "Microsoft.AppConfiguration/configurationStores/";
    private static final String TOKEN_FAILED = "Authorization token failed validation";
    private static final String WRONG_ISSUER = "The access token is from the wrong issuer. It must match the AD tenant"
            + " associated with the subscription to which the configuration store belongs. If you just transferred"
            + " your subscription and see this error message, please try back later.";
    /** The newer audience of each cloud, keyed by the cloud's App Configuration DNS suffix. */
    private static final Map<String, String> AUDIENCES = Map.of(
            "azconfig.io", "https://appconfig.azure.com",
            "azconfig.azure.us", "https://appconfig.azure.us",
            "azconfig.azure.cn", "https://appconfig.azure.cn");

    private final EmulatorConfig config;
    private final AppConfigArmService stores;
    private final TokenValidator tokens;
    private final RoleAssignmentEvaluator roles;

    @Inject
    public AppConfigAccess(EmulatorConfig config, AppConfigArmService stores, TokenValidator tokens,
                           RoleAssignmentEvaluator roles) {
        this.config = config;
        this.stores = stores;
        this.tokens = tokens;
        this.roles = roles;
    }

    /** The refusal for a data-plane request of {@code account}, or empty when it may be served. */
    public Optional<Response> refusal(AzureRequest req, String account) {
        if (!config.strictAppConfigKeys()) {
            return Optional.empty();
        }
        String authorization = header(req, "Authorization");
        if (authorization.regionMatches(true, 0, BEARER_SCHEME, 0, BEARER_SCHEME.length())) {
            return bearerRefusal(req, account, authorization);
        }
        if (!authorization.regionMatches(true, 0, HMAC_SCHEME, 0, HMAC_SCHEME.length())) {
            return refuse(req, Response.status(401).header("WWW-Authenticate", CHALLENGE).build(), "no credential");
        }
        return hmacRefusal(req, account, authorization.substring(HMAC_SCHEME.length()));
    }

    private Optional<Response> hmacRefusal(AzureRequest req, String account, String parameters) {
        Map<String, String> sent = parameters(parameters);
        for (String name : REQUIRED_PARAMETERS) {
            if (sent.getOrDefault(name, "").isEmpty()) {
                return invalid(req, name + " is required");
            }
        }
        List<String> signedHeaders = List.of(sent.get("SignedHeaders").toLowerCase(Locale.ROOT).split(";"));
        String dateHeader = signedHeaders.contains("x-ms-date") ? "x-ms-date" : "date";
        for (String required : List.of(dateHeader, "host", "x-ms-content-sha256")) {
            if (!signedHeaders.contains(required)) {
                return invalid(req, (required.equals("date") ? "x-ms-date" : required) + " is required as a signed header");
            }
        }
        List<String> values = new ArrayList<>();
        for (String name : signedHeaders) {
            String value = name.equals("host") ? host(req) : header(req, name);
            if (value.isEmpty()) {
                return invalid(req, "Signed request header '" + name + "' is not provided");
            }
            values.add(value);
        }
        String date = header(req, "x-ms-date").isEmpty() ? header(req, "Date") : header(req, "x-ms-date");
        Optional<Instant> sentAt = parseDate(date);
        if (sentAt.isEmpty()) {
            return invalid(req, "Invalid access token date");
        }
        if (Duration.between(sentAt.get(), Instant.now()).abs().compareTo(DATE_WINDOW) > 0) {
            return invalid(req, "The access token has expired");
        }
        Optional<Map<String, Object>> key = stores.dataPlaneKeys(account).stream()
                .filter(candidate -> sent.get("Credential").equals(candidate.get("id"))).findFirst();
        if (key.isEmpty()) {
            return invalid(req, "Invalid Credential");
        }
        byte[] signature = sent.get("Signature").getBytes(StandardCharsets.UTF_8);
        boolean signed = false;
        for (String pathAndQuery : signedPaths(req)) {
            String stringToSign = req.method().toUpperCase(Locale.ROOT) + "\n" + pathAndQuery + "\n"
                    + String.join(";", values);
            byte[] expected = hmac(String.valueOf(key.get().get("value")), stringToSign)
                    .getBytes(StandardCharsets.UTF_8);
            signed |= MessageDigest.isEqual(expected, signature);
        }
        if (!signed) {
            return invalid(req, "Invalid Signature");
        }
        if (Boolean.TRUE.equals(key.get().get("readOnly")) && !READS.contains(req.method().toUpperCase(Locale.ROOT))) {
            return refuse(req, Response.status(403).build(), "a read-only key signed a write");
        }
        return Optional.empty();
    }

    private Optional<Response> bearerRefusal(AzureRequest req, String account, String authorization) {
        Set<String> audiences = audiences(cloud(req));
        Optional<TokenValidator.Rejection> rejection = tokens.validate(authorization,
                aud -> audiences.contains(aud.endsWith("/") ? aud.substring(0, aud.length() - 1) : aud));
        if (rejection.isPresent()) {
            return bearerInvalid(req, TOKEN_FAILED, rejection.get().message());
        }
        Optional<String> tenant = stores.dataPlaneTenant(account);
        String tokenTenant = TokenTenantHint.of(authorization).orElse("");
        if (tenant.isPresent() && !tenant.get().equalsIgnoreCase(tokenTenant)) {
            return bearerInvalid(req, WRONG_ISSUER, "the token's tenant is not the store's");
        }
        return config.strictDataRoles() ? roleRefusal(req, account, authorization, tokenTenant) : Optional.empty();
    }

    /** {@code strict-data-roles}: the token's principal must hold the request's data action on the store. */
    private Optional<Response> roleRefusal(AzureRequest req, String account, String authorization, String tenant) {
        String dataAction = dataAction(req);
        String principal = BearerClaims.parse(authorization).oid();
        Optional<String> store = stores.dataPlaneStoreId(account);
        if (store.isEmpty() || !roles.allowsDataAction(tenant, principal, store.get(), dataAction)) {
            LOG.infov("Refused {0} /{1}: {2} holds no role allowing {3} on {4}"
                            + " (floci-az.parity-overrides.strict-data-roles is on)", req.method(), req.resourcePath(),
                    principal, dataAction, store.orElse("a store with no Microsoft.AppConfiguration resource"));
            return Optional.of(Response.status(403).build());
        }
        return Optional.empty();
    }

    /** The data action a request needs: its resource from the path's first segment, its verb from the method. */
    static String dataAction(AzureRequest req) {
        String path = req.resourcePath() == null ? "" : req.resourcePath();
        String first = path.split("[/?]", 2)[0];
        String method = req.method().toUpperCase(Locale.ROOT);
        if (first.equals("snapshots") || first.equals("operations")) {
            String verb = switch (method) {
                case "GET", "HEAD" -> "read";
                case "PATCH" -> "archive/action";
                default -> "write";
            };
            return DATA_ACTION_PREFIX + "snapshots/" + verb;
        }
        String verb = switch (method) {
            case "GET", "HEAD" -> "read";
            case "DELETE" -> first.equals("locks") ? "write" : "delete";
            default -> "write";
        };
        return DATA_ACTION_PREFIX + "keyValues/" + verb;
    }

    private static Set<String> audiences(CloudProfile cloud) {
        return cloud.suffix(CloudSuffix.APPCONFIG)
                .map(suffix -> AUDIENCES.containsKey(suffix) ? Set.of("https://" + suffix, AUDIENCES.get(suffix))
                        : Set.of("https://" + suffix))
                .orElse(Set.of());
    }

    private CloudProfile cloud(AzureRequest req) {
        return req.scope() == null ? CloudCatalog.forNameOrPublic(config.cloud().defaultCloud()) : req.scope().cloud();
    }

    /** {@code Credential}, {@code SignedHeaders} and {@code Signature}, separated by {@code &} or by commas. */
    private static Map<String, String> parameters(String parameters) {
        Map<String, String> parsed = new LinkedHashMap<>();
        for (String part : parameters.split("[&,]")) {
            int equals = part.indexOf('=');
            if (equals > 0) {
                parsed.put(part.substring(0, equals).trim(), part.substring(equals + 1).trim());
            }
        }
        return parsed;
    }

    /**
     * The path and query a client may have signed: the request's own, as the Java SDK and Learn's sample sign it, and
     * the same without the store's {@code /{store}-appconfig} segment. azure-appconfiguration (Python) signs the URL
     * relative to the store's endpoint; on Azure the endpoint is the host's root, so both are the same there, and only
     * floci-az's path-style endpoint tells them apart.
     */
    private static List<String> signedPaths(AzureRequest req) {
        String raw = req.rawPath() == null ? "" : req.rawPath();
        String query = req.rawQuery() == null || req.rawQuery().isEmpty() ? "" : "?" + req.rawQuery();
        int slash = raw.indexOf('/');
        if (slash < 0) {
            return List.of("/" + raw + query);
        }
        return List.of("/" + raw + query, raw.substring(slash) + query);
    }

    private static String host(AzureRequest req) {
        String host = header(req, "Host");
        return host.isEmpty() && req.authority() != null ? req.authority() : host;
    }

    private static Optional<Instant> parseDate(String date) {
        if (date.isEmpty()) {
            return Optional.empty();
        }
        for (DateTimeFormatter format : DATE_FORMATS) {
            try {
                return Optional.of(ZonedDateTime.parse(date, format).toInstant());
            } catch (DateTimeParseException e) {
                // Not this format: the next one may read it.
            }
        }
        return Optional.empty();
    }

    private static String hmac(String base64Key, String stringToSign) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(Base64.getDecoder().decode(base64Key), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(stringToSign.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Unable to compute an App Configuration signature", e);
        }
    }

    private static String header(AzureRequest req, String name) {
        String value = req.headers() == null ? null : req.headers().getHeaderString(name);
        return value == null ? "" : value;
    }

    private static Optional<Response> invalid(AzureRequest req, String description) {
        return refuse(req, Response.status(401).header("WWW-Authenticate",
                "HMAC-SHA256 error=\"invalid_token\" error_description=\"" + description + "\", Bearer").build(),
                description);
    }

    private static Optional<Response> bearerInvalid(AzureRequest req, String description, String why) {
        return refuse(req, Response.status(401).header("WWW-Authenticate",
                "HMAC-SHA256, Bearer error=\"invalid_token\", error_description=\"" + description + "\"").build(), why);
    }

    private static Optional<Response> refuse(AzureRequest req, Response response, String why) {
        // The answer reads as Azure's; the log is where the emulator says which switch refused it and why.
        LOG.infov("Refused {0} /{1}: {2} (floci-az.parity-overrides.strict-app-config-keys is on)", req.method(),
                req.resourcePath(), why);
        return Optional.of(response);
    }
}
