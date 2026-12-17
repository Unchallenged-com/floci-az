package io.floci.az.services.storageaccounts;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.arm.ArmResourceId;
import io.floci.az.core.arm.GlobalNameRegistry;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.core.auth.StorageAccessRefusal;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.cloud.CloudSuffix;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.authorization.RoleAssignmentEvaluator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Stream;

/**
 * {@code parity-overrides.strict-data-roles} for Blob, Queue and Table requests whose Bearer token
 * {@code strict-storage-access} accepted: the token's principal, or a group it belongs to, must hold a role at the
 * container, queue or table, the account or a scope above it, that allows the operation, as Learn's "Authorize with
 * Microsoft Entra ID" (Storage REST, "Permissions for calling data operations") lists the RBAC action of each
 * operation. An action on a blob, a message or an entity is a data action, checked against the roles'
 * {@code DataActions}; one on the service, a container, a queue or a table is a control-plane action, checked against
 * their {@code Actions}, as the built-in Storage roles hold them. The refusal is
 * {@code 403 AuthorizationPermissionMismatch}, "This request is not authorized to perform this operation using this
 * permission.", the answer Learn's troubleshooting guide and recorded errors of 2026 give for a missing role.
 *
 * <p>A request the roles refuse may still be granted otherwise, as a hierarchical namespace account's POSIX ACLs
 * grant it: the caller passes what grants it ({@link #refusal(AzureRequest, Optional, Predicate)}), asked only for a
 * principal of the account's own tenant, since Learn's "Access control lists (ACLs) in Azure Data Lake Storage" says
 * "ACLs apply only to security principals in the same tenant".
 *
 * <p>An account with no {@code Microsoft.Storage/storageAccounts} resource, such as the development account, has no
 * scope a role could be assigned at, so a role-checked request to it is refused.
 */
@ApplicationScoped
public class StorageDataRoles {

    private static final Logger LOG = Logger.getLogger(StorageDataRoles.class);
    private static final String PREFIX = "Microsoft.Storage/storageAccounts/";

    /**
     * One RBAC action of an operation.
     *
     * @param name the action after {@code Microsoft.Storage/storageAccounts/}
     * @param data whether it is a data action (on a blob, message or entity) rather than a control-plane action
     */
    public record Action(String name, boolean data) {

        /** A control-plane action, such as {@code blobServices/containers/write}. */
        public static Action control(String name) {
            return new Action(name, false);
        }

        /** A data action, such as {@code blobServices/containers/blobs/read}. */
        public static Action data(String name) {
            return new Action(name, true);
        }
    }

    /**
     * What an operation needs: the scope below the account it addresses ({@code /blobServices/default/containers/c},
     * or empty for the account itself), and the sets of actions, any one of which, held whole, allows it ("A or (B and
     * C)" in Learn's tables).
     */
    public record Operation(String scope, List<List<Action>> anyOf) {

        /** An operation that needs {@code action} alone. */
        public static Operation of(String scope, Action action) {
            return new Operation(scope, List.of(List.of(action)));
        }

        /** An operation that needs any one of {@code actions}. */
        public static Operation either(String scope, Action... actions) {
            return new Operation(scope, Arrays.stream(actions).map(List::of).toList());
        }

        /** This operation needing {@code action} too, whichever of its choices is taken. */
        public Operation and(Action action) {
            return new Operation(scope, anyOf.stream()
                    .map(actions -> Stream.concat(actions.stream(), Stream.of(action)).toList()).toList());
        }
    }

    /**
     * The principal of an accepted Bearer token, of the account's tenant, as a check other than its roles sees it.
     *
     * @param objectId        its {@code oid}
     * @param groups          itself and every group it belongs to, transitively, lowercased
     * @param holdsDataAction whether its roles allow a data action (after {@code Microsoft.Storage/storageAccounts/})
     *                        at the operation's scope
     */
    public record Caller(String objectId, Set<String> groups, Predicate<String> holdsDataAction) {
    }

    private final EmulatorConfig config;
    private final GlobalNameRegistry names;
    private final RoleAssignmentEvaluator roles;
    private final AzureDirectory directory;

    @Inject
    public StorageDataRoles(EmulatorConfig config, GlobalNameRegistry names, RoleAssignmentEvaluator roles,
                            AzureDirectory directory) {
        this.config = config;
        this.names = names;
        this.roles = roles;
        this.directory = directory;
    }

    /**
     * The refusal for a Bearer request whose token was accepted, or empty when its principal may run
     * {@code operation}; empty when {@code strict-data-roles} is off or the operation is not one the switch checks.
     */
    public Optional<StorageAccessRefusal> refusal(AzureRequest request, Optional<Operation> operation) {
        return refusal(request, operation, caller -> false);
    }

    /**
     * As {@link #refusal(AzureRequest, Optional)}, but a request the roles refuse is served when {@code grants}
     * accepts its caller.
     */
    public Optional<StorageAccessRefusal> refusal(AzureRequest request, Optional<Operation> operation,
                                                  Predicate<Caller> grants) {
        return refusal(request, request.headers().getHeaderString("Authorization"), request.accountName(), operation,
                grants);
    }

    /**
     * As {@link #refusal(AzureRequest, Optional)}, for the principal of another accepted Bearer token on another
     * account than the request's: the source of a copy, read with the request's own token or with the token of its
     * {@code x-ms-copy-source-authorization}.
     *
     * @param authorization the {@code Bearer} header value whose principal is checked
     * @param accountName the account {@code operation} is scoped in
     */
    public Optional<StorageAccessRefusal> refusal(AzureRequest request, String authorization, String accountName,
                                                  Optional<Operation> operation) {
        return refusal(request, authorization, accountName, operation, caller -> false);
    }

    /**
     * As {@link #refusal(AzureRequest, String, String, Optional)}, but a request the roles refuse is served when
     * {@code grants} accepts its caller.
     */
    public Optional<StorageAccessRefusal> refusal(AzureRequest request, String authorization, String accountName,
                                                  Optional<Operation> operation, Predicate<Caller> grants) {
        if (!config.strictDataRoles() || operation.isEmpty()) {
            return Optional.empty();
        }
        BearerClaims token = BearerClaims.parse(authorization);
        String tenant = token.claims().getOrDefault("tid", "");
        CloudProfile cloud = request.scope() == null
                ? CloudCatalog.forNameOrPublic(config.cloud().defaultCloud()) : request.scope().cloud();
        Optional<ArmResourceId> resource = names.owner(cloud, CloudSuffix.BLOB, accountName);
        Optional<String> account = resource.map(ArmResourceId::id);
        if (account.isPresent()) {
            String scope = account.get() + operation.get().scope();
            boolean allowed = operation.get().anyOf().stream().anyMatch(actions -> actions.stream()
                    .allMatch(action -> action.data()
                            ? roles.allowsDataAction(tenant, token.oid(), scope, PREFIX + action.name())
                            : roles.allowsAction(tenant, token.oid(), scope, PREFIX + action.name())));
            if (allowed) {
                return Optional.empty();
            }
            boolean sameTenant =
                    directory.tenantOfSubscription(resource.get().subscriptionId()).equalsIgnoreCase(tenant);
            if (sameTenant && token.oid() != null && grants.test(new Caller(token.oid(),
                    roles.principalAndGroups(tenant, token.oid().toLowerCase(Locale.ROOT)),
                    action -> roles.allowsDataAction(tenant, token.oid(), scope, PREFIX + action)))) {
                LOG.infov("Granted {0} /{1} to {2}, which holds no role allowing {3} on {4}, by the paths' ACLs",
                        request.method(), request.resourcePath(), token.oid(), operation.get().anyOf(), scope);
                return Optional.empty();
            }
        }
        // The answer reads as Azure's; the log is where the emulator says which switch refused it and why.
        LOG.infov("Refused {0} /{1}: {2} holds no role allowing {3} on {4}"
                        + " (floci-az.parity-overrides.strict-data-roles is on)", request.method(), request.resourcePath(),
                token.oid(), operation.get().anyOf(),
                account.map(id -> id + operation.get().scope()).orElse("an account with no ARM resource"));
        return Optional.of(StorageAccessRefusal.permissionMismatch());
    }

    /**
     * Under {@code strict-data-roles}, the principal a user delegation SAS names in {@code suoid}, as the ACL check
     * Learn's "Create a user delegation SAS" runs "against the object ID" sees it: its groups in the tenant of the
     * account, and no role standing for an ACL permission. Empty when the switch is off or the account has no ARM
     * resource.
     */
    public Optional<Caller> agent(AzureRequest request, String objectId) {
        if (!config.strictDataRoles()) {
            return Optional.empty();
        }
        CloudProfile cloud = request.scope() == null
                ? CloudCatalog.forNameOrPublic(config.cloud().defaultCloud()) : request.scope().cloud();
        return names.owner(cloud, CloudSuffix.BLOB, request.accountName()).map(resource -> {
            String tenant = directory.tenantOfSubscription(resource.subscriptionId());
            return new Caller(objectId, roles.principalAndGroups(tenant, objectId.toLowerCase(Locale.ROOT)),
                    action -> false);
        });
    }
}
