package io.floci.az.services.authorization;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.SyntheticHttpHeaders;
import io.floci.az.core.arm.ArmCall;
import io.floci.az.core.arm.ArmErrors;
import io.floci.az.core.arm.ArmRequestRule;
import io.floci.az.core.arm.ArmVerdict;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.core.directory.AzureDirectory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * {@code parity-overrides.strict-arm-roles}: an ARM request is served only when its caller holds a role that allows
 * the request's operation at the request's scope or a scope above it ({@link RoleAssignmentEvaluator#allowsAction});
 * otherwise it is {@code 403 AuthorizationFailed} ({@link ArmErrors#authorizationFailed}).
 *
 * <p>The operation is spelled as Learn's "Azure resource provider operations" and the recorded refusals spell it:
 * the provider namespace, the resource types the path walks through ({@code Microsoft.Resources/subscriptions} and
 * {@code resourceGroups} before any provider section), then {@code read} for {@code GET} and {@code HEAD},
 * {@code write} for {@code PUT} and {@code PATCH}, {@code delete}, and for {@code POST} the path's last segment and
 * {@code action} ({@code Microsoft.Storage/storageAccounts/listKeys/action}). The scope is the request's path, as the
 * recorded refusals name it, segments spelled as the client sent them; for a collection or an action, which no
 * recording shows, the resource or scope it is under.
 *
 * <p>Not evaluated: requests floci-az makes to itself ({@link SyntheticHttpHeaders}), whose caller was checked on the
 * way in; and the tenant-wide enumerations that name no scope ({@code GET /subscriptions}, {@code /tenants},
 * {@code /providers}, {@code /providers/{namespace}} and its {@code operations}). The principals of
 * {@code services.authorization.bootstrap-owners} pass as an Owner at the tenant root would.
 *
 * <p>Runs after the token checks, which answer {@code 401} first, and before anything acts for the subscription, so
 * a refused request registers nothing and writes no Activity Log entry: no source shows Azure logging one.
 */
@ApplicationScoped
public class RoleAssignmentRule implements ArmRequestRule {

    /** Position in the gate: after the token and its tenant are checked, before the subscription rule. */
    public static final int ORDER = 0;

    private static final Logger LOG = Logger.getLogger(RoleAssignmentRule.class);
    private static final String RESOURCES = "Microsoft.Resources";
    private static final String PROVIDERS = "providers";

    private final RoleAssignmentEvaluator roles;
    private final AzureDirectory directory;
    private final boolean strict;
    private final Set<String> bootstrapOwners;

    @Inject
    public RoleAssignmentRule(RoleAssignmentEvaluator roles, AzureDirectory directory, EmulatorConfig config) {
        this.roles = roles;
        this.directory = directory;
        this.strict = config.strictArmRoles();
        this.bootstrapOwners = config.services().authorization().bootstrapOwners().orElse(List.of()).stream()
                .map(String::trim).map(id -> id.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }

    @Override
    public int order() {
        return ORDER;
    }

    @Override
    public ArmVerdict enter(ArmCall call) {
        AzureRequest request = call.request();
        if (!strict || request == null || call.id() == null || call.method() == null
                || request.headers() instanceof SyntheticHttpHeaders) {
            return ArmVerdict.proceed();
        }
        List<String> segments = List.of(call.id().id().substring(1).split("/"));
        if (enumeration(segments)) {
            return ArmVerdict.proceed();
        }
        BearerClaims caller = BearerClaims.of(request);
        if (caller.oid() != null && bootstrapOwners.contains(caller.oid().toLowerCase(Locale.ROOT))) {
            return ArmVerdict.proceed();
        }
        Operation operation = operation(call.method(), segments);
        if (roles.allowsAction(tenant(call, caller), caller.oid(), operation.scope(), operation.action())) {
            return ArmVerdict.proceed();
        }
        LOG.infov("Refused {0} {1}: {2} holds no role allowing {3} (floci-az.parity-overrides.strict-arm-roles is on)",
                call.method(), call.id().id(), caller.oid(), operation.action());
        String client = caller.upn() != null ? caller.upn() : caller.appId() != null ? caller.appId() : "";
        return ArmVerdict.respond(ArmErrors.authorizationFailed(client, caller.oid() == null ? "" : caller.oid(),
                operation.action(), operation.scope()));
    }

    /** What a request does, and the scope it does it at. */
    record Operation(String action, String scope) {
    }

    /** The tenant whose groups and tenant root count: the token's, else the scope's. */
    private String tenant(ArmCall call, BearerClaims caller) {
        String tid = caller.claims().get("tid");
        if (tid != null) {
            return tid;
        }
        return call.scope() != null && call.scope().tenantId() != null ? call.scope().tenantId()
                : directory.defaultTenantId();
    }

    /** A tenant-wide listing that names no scope to evaluate a role at. */
    private static boolean enumeration(List<String> segments) {
        String first = segments.getFirst();
        if (segments.size() == 1) {
            return first.equalsIgnoreCase("subscriptions") || first.equalsIgnoreCase("tenants")
                    || first.equalsIgnoreCase(PROVIDERS);
        }
        return first.equalsIgnoreCase(PROVIDERS)
                && (segments.size() == 2 || segments.size() == 3 && segments.get(2).equalsIgnoreCase("operations"));
    }

    /**
     * The operation a request performs. The path alternates type and name segments; a {@code providers/{namespace}}
     * section in a type position starts the namespace's types over, so an extension resource is its own provider's
     * ({@code Microsoft.Authorization/roleAssignments}). A path that ends on a type addresses a collection, or for a
     * {@code POST} an action; its scope is then what that collection or action is under, without the
     * {@code providers/{namespace}} section that only names the provider.
     */
    static Operation operation(String method, List<String> segments) {
        String namespace = RESOURCES;
        List<String> types = new ArrayList<>();
        int names = 0;
        int section = -1;
        for (int i = 0; i < segments.size(); i++) {
            String segment = segments.get(i);
            boolean atType = types.size() == names;
            if (atType && segment.equalsIgnoreCase(PROVIDERS) && i + 1 < segments.size()) {
                namespace = segments.get(i + 1);
                types.clear();
                names = 0;
                section = i;
                i++;
            } else if (atType) {
                types.add(segment);
            } else {
                names++;
            }
        }
        int scopeEnd = segments.size();
        if (types.isEmpty()) {
            // A provider namespace itself: GET /subscriptions/{sub}/providers/{namespace}.
            namespace = RESOURCES;
            types = List.of("subscriptions", PROVIDERS);
            scopeEnd = section;
        } else if (types.size() > names) {
            scopeEnd = types.size() == 1 && section >= 0 ? section : segments.size() - 1;
        }
        String verb = switch (method.toUpperCase(Locale.ROOT)) {
            case "GET", "HEAD" -> "read";
            case "PUT", "PATCH" -> "write";
            case "DELETE" -> "delete";
            default -> "action";
        };
        return new Operation(namespace + "/" + String.join("/", types) + "/" + verb,
                "/" + String.join("/", segments.subList(0, scopeEnd)));
    }
}
