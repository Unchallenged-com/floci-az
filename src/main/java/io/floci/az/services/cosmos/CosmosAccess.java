package io.floci.az.services.cosmos;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.core.auth.TokenTenantHint;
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
 * ask for first (the Java SDK without the port), by the tenant of the account's subscription when the account is
 * an ARM resource. Resource tokens are refused: the emulator serves no users or permissions to issue them. A refused
 * Entra token answers {@code 401} with the sub-status of the check it failed, as the SDKs' {@code SubStatusCodes}
 * name them: {@code 5003} ({@code AadTokenInvalidFormat}), {@code 5004} ({@code AadTokenInvalidSignature}),
 * {@code 5005} ({@code AadTokenNotYetValid}), {@code 5006} ({@code AadTokenExpired}), {@code 5007}
 * ({@code AadTokenInvalidIssuer}) or {@code 5008} ({@code AadTokenInvalidAudience}); the messages are the emulator's.
 *
 * <p>What locks an account down to Entra ID, as Learn's "Connect to Azure Cosmos DB for NoSQL using role-based access
 * control and Microsoft Entra ID" and "Troubleshoot forbidden exceptions" describe it, with the messages of the
 * service's resource strings ({@code AadLocalAuthDisabled}, {@code AadAuthActionNotSupported}) and the sub-status
 * codes of the SDKs' {@code SubStatusCodes}:
 * <ul>
 *   <li>An account with {@code disableLocalAuth} refuses every master key token: {@code 401}, sub-status
 *       {@code 5202} ({@code LocalAuthDisabled}).</li>
 *   <li>An Entra token cannot create, replace or delete databases, containers, scripts or any resource other than
 *       items: {@code 403}, sub-status {@code 5300} ({@code RbacOperationNotSupported}), naming the request as
 *       {@code [{method} {path}]}. Reads, queries, item writes, stored procedure runs and conflict deletes are data
 *       operations.</li>
 *   <li>A token from another tenant than the account's: {@code 401}, sub-status {@code 5007}
 *       ({@code AadTokenInvalidIssuer}), with the emulator's message.</li>
 * </ul>
 *
 * <p>With {@code parity-overrides.strict-data-roles}, the token's principal must also hold the data action the request
 * needs ({@link CosmosDataRoles}): {@code 403} with the service's {@code AadAuthRequestBlocked} message, sub-status
 * {@code 5301} ({@code RbacUnauthorizedMetadataRequest}) for {@code readMetadata} and {@code 5302}
 * ({@code RbacUnauthorizedNameBasedDataRequest}) for the rest; reading the account needs {@code readMetadata} at any
 * scope, refused with {@code AadAuthDatabaseAccountRequestBlocked}.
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
    private static final String LOCAL_AUTH_DISABLED =
            "Local Authorization is disabled. Use an AAD token to authorize all requests.";
    private static final String NOT_AUTHORIZED_BY_AAD = "Request blocked by Auth %s : The given request [%s %s] cannot"
            + " be authorized by AAD token in data plane. Learn more: https://aka.ms/cosmos-native-rbac.";
    private static final String BLOCKED = "Request blocked by Auth %s : Request is blocked because principal [%s] does"
            + " not have required RBAC permissions to perform action [%s] on resource [%s]. Learn more:"
            + " https://aka.ms/cosmos-native-rbac.";
    private static final String ACCOUNT_READ_BLOCKED = "Request blocked by Auth %s : Request for Read DatabaseAccount is"
            + " blocked because principal [%s] does not have required RBAC permissions to perform action [%s] on any"
            + " scope. Learn more: https://aka.ms/cosmos-native-rbac.";
    private static final String COSMOS_AUDIENCE = "https://cosmos.azure.com";
    /** The resource types whose writes are data operations: items, and conflicts, deleted by manageConflicts. */
    private static final Set<String> DATA_RESOURCE_TYPES = Set.of("docs", "conflicts");
    /** The read verbs a read-only key signs; a query and a query plan are POSTs that read, told apart by headers. */
    private static final Set<String> READ_VERBS = Set.of("get", "head");

    /** Why a request is refused: its status, code, sub-status ({@code 0} when Azure sends none) and message. */
    public record Refusal(int status, String code, int subStatus, String message) {
    }

    private final EmulatorConfig config;
    private final CosmosAccountKeys keys;
    private final TokenValidator tokens;
    private final CosmosArmService accounts;
    private final CosmosDataRoles roles;

    @Inject
    public CosmosAccess(EmulatorConfig config, CosmosAccountKeys keys, TokenValidator tokens,
                        CosmosArmService accounts, CosmosDataRoles roles) {
        this.config = config;
        this.keys = keys;
        this.tokens = tokens;
        this.accounts = accounts;
        this.roles = roles;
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
        Optional<CosmosArmService.AccountAccess> settings = accounts.accountAccess(account);
        if (type.equalsIgnoreCase("aad")) {
            return entraRefusal(req, account, "Bearer " + signature, endpointOrigin, settings);
        }
        if (settings.isPresent() && settings.get().localAuthDisabled()) {
            return refuse(req, 401, "Unauthorized", 5202, LOCAL_AUTH_DISABLED);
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

    private Optional<Refusal> entraRefusal(AzureRequest req, String account, String authorization,
                                           String endpointOrigin,
                                           Optional<CosmosArmService.AccountAccess> settings) {
        Optional<TokenValidator.Rejection> rejection = tokens.validate(authorization,
                aud -> audienceAccepted(aud, endpointOrigin));
        if (rejection.isPresent()) {
            return refuse(req, 401, "Unauthorized", subStatus(rejection.get().check()), rejection.get().message());
        }
        String tokenTenant = TokenTenantHint.of(authorization).orElse("");
        if (settings.isPresent() && !settings.get().tenantId().equalsIgnoreCase(tokenTenant)) {
            return refuse(req, 401, "Unauthorized", 5007, "The access token was issued by tenant '" + tokenTenant
                    + "', not by the account's tenant '" + settings.get().tenantId() + "'.");
        }
        if (!isDataOperation(req)) {
            return refuse(req, 403, "Forbidden", 5300, String.format(NOT_AUTHORIZED_BY_AAD, account,
                    req.method().toUpperCase(Locale.ROOT), "/" + pathOf(req)));
        }
        return config.strictDataRoles() ? roleRefusal(req, account, authorization, tokenTenant, settings)
                : Optional.empty();
    }

    /**
     * The sub-status of a refused Entra token: the SDKs' {@code SubStatusCodes} for the check it failed, in the range
     * they list for {@code 401} user-side token errors.
     */
    private static int subStatus(TokenValidator.Check check) {
        return switch (check) {
            case HEADER -> 5000;
            case FORMAT -> 5003;
            case SIGNATURE -> 5004;
            case NOT_YET_VALID -> 5005;
            case EXPIRED -> 5006;
            case ISSUER -> 5007;
            case AUDIENCE -> 5008;
        };
    }

    /** {@code strict-data-roles}: the token's principal must hold the data action the request needs. */
    private Optional<Refusal> roleRefusal(AzureRequest req, String account, String authorization, String tenant,
                                          Optional<CosmosArmService.AccountAccess> settings) {
        CosmosDataRoles.Need need = CosmosDataRoles.need(req, pathOf(req));
        String principal = BearerClaims.parse(authorization).oid();
        if (settings.isPresent() && roles.allows(settings.get().id(), tenant, principal, need)) {
            return Optional.empty();
        }
        String message = need.anyScope() ? String.format(ACCOUNT_READ_BLOCKED, account, principal, need.dataAction())
                : String.format(BLOCKED, account, principal, need.dataAction(), need.scope());
        return refuse(req, 403, "Forbidden", need.metadata() ? 5301 : 5302, message);
    }

    /**
     * Whether an Entra token may make the request: any read or query, and the writes the data actions name, those on
     * items ({@code docs}), the deletion of a conflict, and the run of a stored procedure
     * ({@code POST .../sprocs/{id}}).
     */
    private static boolean isDataOperation(AzureRequest req) {
        if (isRead(req)) {
            return true;
        }
        List<String> segments = Arrays.stream(pathOf(req).split("/")).filter(s -> !s.isEmpty()).toList();
        if (segments.isEmpty()) {
            return false;
        }
        String resourceType = segments.size() % 2 == 1 ? segments.getLast() : segments.get(segments.size() - 2);
        if (DATA_RESOURCE_TYPES.contains(resourceType.toLowerCase(Locale.ROOT))) {
            return true;
        }
        return "POST".equalsIgnoreCase(req.method()) && segments.size() % 2 == 0
                && resourceType.equalsIgnoreCase("sprocs");
    }

    private static String pathOf(AzureRequest req) {
        String path = req.resourcePath() == null ? "" : req.resourcePath();
        int query = path.indexOf('?');
        return query >= 0 ? path.substring(0, query) : path;
    }

    /**
     * The Java SDK asks for {@code scheme://host/.default} of its endpoint, dropping the port: an Azure account
     * endpoint has none, so the account's origin is accepted with or without the port it is served on here.
     */
    private static boolean audienceAccepted(String audience, String endpointOrigin) {
        String trimmed = audience.endsWith("/") ? audience.substring(0, audience.length() - 1) : audience;
        return COSMOS_AUDIENCE.equals(trimmed) || endpointOrigin.equalsIgnoreCase(trimmed)
                || withoutPort(endpointOrigin).equalsIgnoreCase(trimmed);
    }

    private static String withoutPort(String origin) {
        int port = origin.lastIndexOf(':');
        return port > origin.indexOf("//") && origin.indexOf(']', port) < 0 ? origin.substring(0, port) : origin;
    }

    /**
     * The payloads a master key token of this request may sign: the resource addressed by name, then, for a link
     * whose last segment is a resource id, by that id lowercase. The first is the one a refusal names.
     */
    static List<String> payloads(AzureRequest req, String xDate, String date) {
        String path = pathOf(req);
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
        return refuse(req, 401, "Unauthorized", 0, message);
    }

    private static Optional<Refusal> refuse(AzureRequest req, int status, String code, int subStatus,
                                            String message) {
        // The body reads as Azure's; the log is where the emulator says which switch refused it.
        LOG.infov("Refused {0} /{1}: {2} (floci-az.parity-overrides.strict-cosmos-keys is on)", req.method(),
                req.resourcePath(), message.lines().findFirst().orElse(message));
        return Optional.of(new Refusal(status, code, subStatus, message));
    }
}
