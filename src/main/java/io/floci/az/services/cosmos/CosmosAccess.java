package io.floci.az.services.cosmos;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.services.entra.TokenValidator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@code parity-overrides.strict-cosmos-keys} for the NoSQL data plane: a request is served only when one of the
 * account's current keys signed it ({@code type=master}), a read-only key only for a read, or when it carries a token
 * this emulator's Entra issued for Cosmos DB ({@code type=aad}).
 *
 * <p>The master key token is the one Learn's "Access control on Azure Cosmos DB resources" builds: the base64
 * HMAC-SHA256, with the account key, of {@code "{verb}\n{resourceType}\n{resourceLink}\n{date}\n\n"}, the verb and
 * date lowercase, the link the resource's own for a single resource and its parent's for a feed, sent URL-encoded as
 * {@code type=master&ver=1.0&sig={signature}} with the date in {@code x-ms-date}. The SDKs put the {@code Date}
 * header's value, lowercase, on the last line when they send one, and sign a resource addressed by its resource id
 * with that id lowercase. The refusals answer {@code 401} with code {@code Unauthorized} and the messages of the
 * Cosmos DB service's resource strings ({@code MissingAuthHeader}, {@code MissingDateForAuthorization},
 * {@code MismatchToken}); Learn's "Troubleshoot unauthorized exceptions" gives the same 401 for a read-only key used
 * for a write. The message for a refused Entra token is the emulator's.
 *
 * <p>An Entra token must be signed by this emulator, within its lifetime, and issued for
 * {@code https://cosmos.azure.com} (the SDKs' default scope) or for the account's own endpoint origin, which the SDKs
 * ask for first. No role is checked. Resource tokens are refused: the emulator serves no users or permissions to
 * issue them.
 */
@ApplicationScoped
public class CosmosAccess {

    private static final Logger LOG = Logger.getLogger(CosmosAccess.class);

    static final String MISSING_AUTH_HEADER =
            "Required Header authorization is missing. Ensure a valid Authorization token is passed.";
    static final String MISSING_DATE =
            "Authorization token mandates Date headers. Please pass in RFC 1123 style date format.";
    private static final String MISMATCH_TOKEN = "The input authorization token can't serve the request. The wrong key"
            + " is being used or the expected payload is not built as per the protocol. For more info:"
            + " https://aka.ms/cosmosdb-tsg-unauthorized. Server used the following payload to sign: '%s'";
    private static final String COSMOS_AUDIENCE = "https://cosmos.azure.com";
    /** The read verbs a read-only key signs; a query and a query plan are POSTs that read, told apart by headers. */
    private static final Set<String> READ_VERBS = Set.of("get", "head");

    /** Why a request is refused: the message of its {@code 401 Unauthorized}. */
    public record Refusal(String message) {
    }

    private final EmulatorConfig config;
    private final CosmosAccountKeys keys;
    private final TokenValidator tokens;

    @Inject
    public CosmosAccess(EmulatorConfig config, CosmosAccountKeys keys, TokenValidator tokens) {
        this.config = config;
        this.keys = keys;
        this.tokens = tokens;
    }

    /** The refusal for a data-plane request of {@code account}, or empty when it may be served. */
    public Optional<Refusal> refusal(AzureRequest req, String account, String endpointOrigin) {
        if (!config.strictCosmosKeys()) {
            return Optional.empty();
        }
        String header = req.headers() == null ? null : req.headers().getHeaderString("Authorization");
        if (header == null || header.isBlank()) {
            return refuse(req, MISSING_AUTH_HEADER);
        }
        Map<String, String> token = parse(header);
        String type = token.getOrDefault("type", "");
        String signature = token.getOrDefault("sig", "");
        if (type.equalsIgnoreCase("aad")) {
            Optional<TokenValidator.Rejection> rejection = tokens.validate("Bearer " + signature,
                    aud -> audienceAccepted(aud, endpointOrigin));
            return rejection.isEmpty() ? Optional.empty() : refuse(req, rejection.get().message());
        }
        String xDate = header(req, "x-ms-date");
        String date = header(req, "Date");
        if (xDate.isEmpty() && date.isEmpty()) {
            return refuse(req, MISSING_DATE);
        }
        List<String> payloads = payloads(req, xDate, date);
        if (type.equalsIgnoreCase("master") && !signature.isEmpty()) {
            boolean read = isRead(req);
            for (String payload : payloads) {
                Optional<CosmosAccountKeys.Kind> signer = keys.signer(account, payload, signature);
                if (signer.isPresent() && (read || !signer.get().readOnly())) {
                    return Optional.empty();
                }
            }
        }
        return refuse(req, String.format(MISMATCH_TOKEN, payloads.getFirst()));
    }

    private static boolean audienceAccepted(String audience, String endpointOrigin) {
        String trimmed = audience.endsWith("/") ? audience.substring(0, audience.length() - 1) : audience;
        return COSMOS_AUDIENCE.equals(trimmed) || endpointOrigin.equalsIgnoreCase(trimmed);
    }

    /**
     * The payloads a master key token of this request may sign: the resource addressed by name, then, for a link
     * whose last segment is a resource id, by that id lowercase. The first is the one a refusal names.
     */
    static List<String> payloads(AzureRequest req, String xDate, String date) {
        String path = req.resourcePath() == null ? "" : req.resourcePath();
        int query = path.indexOf('?');
        if (query >= 0) {
            path = path.substring(0, query);
        }
        List<String> segments = new ArrayList<>(Arrays.stream(path.split("/")).filter(s -> !s.isEmpty()).toList());
        String resourceType;
        List<String> link;
        if (segments.isEmpty()) {
            resourceType = "";
            link = List.of();
        } else if (segments.size() % 2 == 1) {
            resourceType = segments.getLast();
            link = segments.subList(0, segments.size() - 1);
        } else {
            resourceType = segments.get(segments.size() - 2);
            link = segments;
        }
        String verb = req.method().toLowerCase(Locale.ROOT);
        String dates = xDate.toLowerCase(Locale.ROOT) + "\n" + date.toLowerCase(Locale.ROOT) + "\n";
        List<String> payloads = new ArrayList<>();
        payloads.add(verb + "\n" + resourceType + "\n" + String.join("/", link) + "\n" + dates);
        if (!link.isEmpty()) {
            payloads.add(verb + "\n" + resourceType + "\n" + link.getLast().toLowerCase(Locale.ROOT) + "\n" + dates);
        }
        return payloads;
    }

    /** Whether a read-only key may sign the request: a GET or HEAD, a query or a query plan. */
    private static boolean isRead(AzureRequest req) {
        if (READ_VERBS.contains(req.method().toLowerCase(Locale.ROOT))) {
            return true;
        }
        return "POST".equalsIgnoreCase(req.method())
                && ("True".equalsIgnoreCase(header(req, "x-ms-documentdb-isquery"))
                || "True".equalsIgnoreCase(header(req, "x-ms-cosmos-is-query-plan-request"))
                || "application/query+json".equalsIgnoreCase(header(req, "Content-Type")));
    }

    /** The {@code type}, {@code ver} and {@code sig} of an authorization string, URL-encoded or not. */
    private static Map<String, String> parse(String header) {
        String decoded = header.contains("=") ? header : URLDecoder.decode(header, StandardCharsets.UTF_8);
        Map<String, String> parts = new LinkedHashMap<>();
        for (String part : decoded.split("&")) {
            int equals = part.indexOf('=');
            if (equals > 0) {
                parts.put(part.substring(0, equals).trim().toLowerCase(Locale.ROOT), part.substring(equals + 1));
            }
        }
        return parts;
    }

    private static String header(AzureRequest req, String name) {
        String value = req.headers() == null ? null : req.headers().getHeaderString(name);
        return value == null ? "" : value;
    }

    private static Optional<Refusal> refuse(AzureRequest req, String message) {
        // The body reads as Azure's; the log is where the emulator says which switch refused it.
        LOG.infov("Refused {0} /{1}: {2} (floci-az.parity-overrides.strict-cosmos-keys is on)", req.method(),
                req.resourcePath(), message.lines().findFirst().orElse(message));
        return Optional.of(new Refusal(message));
    }
}
