package io.floci.az.services.authorization;

import io.floci.az.core.arm.ArmJson;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.authorization.RoleDefinitionCatalog.Permission;
import io.floci.az.services.entra.DirectoryReader;
import io.floci.az.services.managementgroups.ManagementGroupStore;
import io.floci.az.services.managementgroups.ManagementGroupStore.Group;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Evaluates the stored role assignments, as Learn's "How Azure RBAC determines if a user has access to a resource"
 * describes it: the assignments of the principal and of the groups it belongs to, transitively, at the resource's
 * scope or any scope above it, and the effective permissions of each role, {@code DataActions} minus
 * {@code NotDataActions}, a {@code *} matching any run of characters and the comparison ignoring case.
 *
 * <p>Only built-in roles exist, so a role is looked up in {@link RoleDefinitionCatalog}. Not evaluated: deny
 * assignments (Azure creates them, clients cannot) and assignment conditions. Group membership is read from the
 * directory when the request is evaluated; Azure reads it from the token, so a membership change reaches a caller
 * only with its next token there. Azure also lets a new assignment take up to minutes to apply; here it applies at
 * once.</p>
 *
 * <p>{@link #allowsAction} evaluates a control-plane action the same way, with each role's {@code Actions} minus
 * {@code NotActions}.</p>
 *
 * <p>It also owns the scope hierarchy the assignment listings walk ({@link #scopeAndAncestors}), and evaluates the
 * grants of a service's own data-plane role system, such as Cosmos DB's {@code sqlRoleAssignments}, with the same
 * group expansion and action matching ({@link #anyGrantAllows}): the service picks the grants whose scope covers the
 * request, as its scopes are not ARM's.</p>
 */
@ApplicationScoped
public class RoleAssignmentEvaluator {

    private static final Pattern SUBSCRIPTION_SCOPE = Pattern.compile("subscriptions/([^/]+)(?:/.*)?");
    private static final Pattern MANAGEMENT_GROUP_SCOPE =
            Pattern.compile("providers/microsoft\\.management/managementgroups/([^/]+)(?:/.*)?");
    private static final String MANAGEMENT_GROUP_PREFIX = "providers/microsoft.management/managementgroups/";

    private final RoleAssignmentStore assignments;
    private final DirectoryReader directory;
    private final AzureDirectory tenants;
    private final ManagementGroupStore managementGroups;

    @Inject
    public RoleAssignmentEvaluator(RoleAssignmentStore assignments, DirectoryReader directory, AzureDirectory tenants,
                                   ManagementGroupStore managementGroups) {
        this.assignments = assignments;
        this.directory = directory;
        this.tenants = tenants;
        this.managementGroups = managementGroups;
    }

    /**
     * A role a service's own data-plane role system grants: the principal or group holding it and the data actions it
     * allows and excludes.
     */
    public record DataGrant(String principalId, List<String> dataActions, List<String> notDataActions) {
    }

    /**
     * Whether {@code principalId} of {@code tenantId}, or a group it belongs to, holds one of {@code grants} that
     * allows {@code dataAction}.
     */
    public boolean anyGrantAllows(String tenantId, String principalId, Collection<DataGrant> grants,
                                  String dataAction) {
        if (principalId == null || principalId.isBlank()) {
            return false;
        }
        Set<String> principals = principalAndGroups(tenantId, principalId.toLowerCase(Locale.ROOT));
        return grants.stream().anyMatch(grant -> principals.contains(grant.principalId().toLowerCase(Locale.ROOT))
                && allows(grant.dataActions(), grant.notDataActions(), dataAction));
    }

    /**
     * Whether {@code principalId} of {@code tenantId}, or a group it belongs to, holds a role at {@code resourceId} or
     * a scope above it that allows {@code dataAction}.
     */
    public boolean allowsDataAction(String tenantId, String principalId, String resourceId, String dataAction) {
        return holds(tenantId, principalId, resourceId,
                permission -> allows(permission.dataActions(), permission.notDataActions(), dataAction));
    }

    /**
     * Whether {@code principalId} of {@code tenantId}, or a group it belongs to, holds a role at {@code scopeId} or a
     * scope above it that allows the control-plane {@code action}.
     */
    public boolean allowsAction(String tenantId, String principalId, String scopeId, String action) {
        return holds(tenantId, principalId, scopeId,
                permission -> allows(permission.actions(), permission.notActions(), action));
    }

    private boolean holds(String tenantId, String principalId, String resourceId, Predicate<Permission> allowed) {
        if (principalId == null || principalId.isBlank()) {
            return false;
        }
        Set<String> principals = principalAndGroups(tenantId, principalId.toLowerCase(Locale.ROOT));
        Set<String> scopes = scopeAndAncestors(scopeKey(resourceId), tenantId);
        for (Map<String, Object> assignment : assignments.all()) {
            Map<String, Object> props = ArmJson.cast(assignment.get("properties"));
            String principal = String.valueOf(props.get("principalId")).toLowerCase(Locale.ROOT);
            String at = scopeKey(String.valueOf(props.get("scope")));
            if (principals.contains(principal) && scopes.contains(qualified(at, tenantOf(assignment)))
                    && grants(String.valueOf(props.get("roleDefinitionId")), allowed)) {
                return true;
            }
        }
        return false;
    }

    /** The tenant an assignment at a management group or the tenant root was made in; the default for older ones. */
    String tenantOf(Map<String, Object> assignment) {
        return assignment.get(RoleAssignmentStore.TENANT_KEY) instanceof String tenant ? tenant
                : tenants.defaultTenantId();
    }

    /**
     * {@code scopeKey} and every scope above it, lowercased and without a leading slash: its parent paths (a resource's
     * group and subscription), the subscription's management group and that group's ancestors, and the tenant root.
     * A subscription that was never placed sits under the tenant root group. Management groups and the tenant root are
     * {@link #qualified} with their tenant, since each tenant has its own hierarchy and those ids do not name it: the
     * tenant is the subscription's own for a subscription scope, and {@code scopeTenant} for the rest.
     */
    Set<String> scopeAndAncestors(String scopeKey, String scopeTenant) {
        Set<String> out = new LinkedHashSet<>();
        String tenant = scopeTenant;
        String group = null;
        Matcher subscription = SUBSCRIPTION_SCOPE.matcher(scopeKey);
        Matcher managementGroup = MANAGEMENT_GROUP_SCOPE.matcher(scopeKey);
        if (subscription.matches()) {
            tenant = tenants.tenantOfSubscription(subscription.group(1));
            group = managementGroups.parentOf(tenant, subscription.group(1)).name();
            StringBuilder prefix = new StringBuilder();
            for (String segment : scopeKey.split("/")) {
                if (!prefix.isEmpty()) {
                    prefix.append('/');
                }
                out.add(prefix.append(segment).toString());
            }
        } else if (managementGroup.matches()) {
            group = managementGroup.group(1);
        }
        out.add(qualified("", tenant));
        if (group != null) {
            out.add(qualified(MANAGEMENT_GROUP_PREFIX + group.toLowerCase(Locale.ROOT), tenant));
            for (Group ancestor : managementGroups.ancestors(tenant, group)) {
                out.add(qualified(MANAGEMENT_GROUP_PREFIX + ancestor.name().toLowerCase(Locale.ROOT), tenant));
            }
        }
        return out;
    }

    /**
     * A scope key as {@link #scopeAndAncestors} compares it: a management group or the tenant root carries its tenant
     * ({@code {tenant}|{key}}); any other scope is unique across tenants as it is.
     */
    static String qualified(String scopeKey, String tenant) {
        boolean tenantBound = scopeKey.isEmpty() || MANAGEMENT_GROUP_SCOPE.matcher(scopeKey).matches();
        return tenantBound ? tenant.toLowerCase(Locale.ROOT) + "|" + scopeKey : scopeKey;
    }

    /** A scope or resource id as the hierarchy compares it: lowercased, without its leading or trailing slash. */
    private static String scopeKey(String id) {
        String key = id.toLowerCase(Locale.ROOT);
        key = key.startsWith("/") ? key.substring(1) : key;
        return key.endsWith("/") ? key.substring(0, key.length() - 1) : key;
    }

    /** The principal and every group it belongs to, directly or through other groups, lowercased. */
    private Set<String> principalAndGroups(String tenantId, String principalId) {
        Set<String> out = new LinkedHashSet<>();
        Deque<String> pending = new ArrayDeque<>(List.of(principalId));
        while (!pending.isEmpty()) {
            String member = pending.pop();
            if (out.add(member)) {
                directory.memberGroupIds(tenantId, member)
                        .forEach(group -> pending.push(group.toLowerCase(Locale.ROOT)));
            }
        }
        return out;
    }

    /** Whether the role {@code roleDefinitionId} names has a permission {@code allowed} accepts. */
    private static boolean grants(String roleDefinitionId, Predicate<Permission> allowed) {
        return RoleDefinitionCatalog.guidOf(roleDefinitionId).flatMap(RoleDefinitionCatalog::byGuid)
                .map(role -> role.permissions().stream().anyMatch(allowed))
                .orElse(false);
    }

    /** {@code patterns} minus {@code notPatterns}: a role's actions, or its data actions, against one action. */
    private static boolean allows(List<String> patterns, List<String> notPatterns, String action) {
        return patterns.stream().anyMatch(pattern -> matches(pattern, action))
                && notPatterns.stream().noneMatch(pattern -> matches(pattern, action));
    }

    private static boolean matches(String pattern, String action) {
        String[] literals = pattern.split("\\*", -1);
        StringBuilder regex = new StringBuilder(Pattern.quote(literals[0]));
        for (int i = 1; i < literals.length; i++) {
            regex.append(".*").append(Pattern.quote(literals[i]));
        }
        return Pattern.compile(regex.toString(), Pattern.CASE_INSENSITIVE).matcher(action).matches();
    }
}
