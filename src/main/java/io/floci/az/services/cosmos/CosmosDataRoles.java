package io.floci.az.services.cosmos;

import io.floci.az.core.AzureRequest;
import io.floci.az.core.StoredObject;
import io.floci.az.services.authorization.RoleAssignmentEvaluator;
import io.floci.az.services.authorization.RoleAssignmentEvaluator.DataGrant;
import io.floci.core.lifecycle.Resettable;
import io.floci.core.storage.StorageBackend;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Cosmos DB's native data-plane role-based access control for the NoSQL API, the one owner of its role definitions,
 * role assignments and their evaluation, as Learn's "Azure Cosmos DB for NoSQL data plane security reference" and
 * "Connect to Azure Cosmos DB for NoSQL using role-based access control and Microsoft Entra ID" describe them. These
 * roles are distinct from Azure RBAC: an Azure role assignment grants no Cosmos DB data action.
 *
 * <p>Every account has the two built-in definitions, Cosmos DB Built-in Data Reader
 * ({@code 00000000-0000-0000-0000-000000000001}) and Data Contributor ({@code ...0002}), and the custom definitions
 * created on it ({@code SqlResources_CreateUpdateSqlRoleDefinition}): a name, assignable scopes and data actions,
 * wildcards included. Learn: Cosmos DB's native RBAC "doesn't support the notDataActions property", so a definition's
 * {@code notDataActions} are kept and answered, never applied. An assignment ({@code sqlRoleAssignments}) gives a
 * definition to a principal or group at a scope of the account: the account ({@code /} or the account's id), a
 * database ({@code /dbs/{db}}) or a container ({@code /dbs/{db}/colls/{c}}), relative or prefixed with the account's
 * id. It covers its scope and everything under it.
 *
 * <p>A request with an Entra token needs one data action ({@link #dataAction}) at its scope: the account for the
 * account itself and its database feed, a database for itself and its container feed, a container for itself and
 * everything in it. Reading the account needs {@code readMetadata} at any scope. Group membership and action matching
 * are {@link RoleAssignmentEvaluator}'s. Assignments live in the {@value #STORE} backend and follow the storage mode.
 */
@ApplicationScoped
public class CosmosDataRoles implements Resettable {

    static final String STORE = "cosmos-sql-role-assignments";
    static final String DEFINITIONS = "sqlRoleDefinitions";
    static final String ASSIGNMENTS = "sqlRoleAssignments";

    private static final String PREFIX = "Microsoft.DocumentDB/databaseAccounts/";
    private static final String CONTAINERS = PREFIX + "sqlDatabases/containers/";
    static final String READ_METADATA = PREFIX + "readMetadata";

    /** A built-in definition: its GUID, Learn's name for it and its data actions. */
    record BuiltIn(String guid, String roleName, List<String> dataActions) {
    }

    static final List<BuiltIn> BUILT_INS = List.of(
            new BuiltIn("00000000-0000-0000-0000-000000000001", "Cosmos DB Built-in Data Reader",
                    List.of(READ_METADATA, CONTAINERS + "items/read", CONTAINERS + "executeQuery",
                            CONTAINERS + "readChangeFeed")),
            new BuiltIn("00000000-0000-0000-0000-000000000002", "Cosmos DB Built-in Data Contributor",
                    List.of(READ_METADATA, CONTAINERS + "*", CONTAINERS + "items/*")));

    /**
     * What a request needs: the data action, and the scope it is needed at, relative to the account, or any scope of
     * the account ({@code anyScope}) to read the account itself.
     */
    public record Need(String dataAction, String scope, boolean anyScope) {

        Need(String dataAction, String scope) {
            this(dataAction, scope, false);
        }

        /** Whether the action is {@code readMetadata}, refused with its own sub-status. */
        boolean metadata() {
            return READ_METADATA.equals(dataAction);
        }
    }

    private final StorageBackend<String, StoredObject> store;
    private final RoleAssignmentEvaluator evaluator;

    @Inject
    public CosmosDataRoles(StorageFactory storageFactory, RoleAssignmentEvaluator evaluator) {
        this.store = storageFactory.create(STORE);
        this.evaluator = evaluator;
    }

    // ── Definitions ──────────────────────────────────────────────────────────

    /** The built-in definition {@code guid} names, if it is one. */
    static Optional<BuiltIn> builtIn(String guid) {
        return BUILT_INS.stream().filter(builtIn -> builtIn.guid().equalsIgnoreCase(guid)).findFirst();
    }

    /** What a custom definition holds: its name, assignable scopes, data actions and the notDataActions it was sent. */
    public record Custom(String roleName, List<String> assignableScopes, List<String> dataActions,
                         List<String> notDataActions) {
    }

    /** The definitions of the account {@code accountId}, built-in first, as {@code ListSqlRoleDefinitions} answers. */
    public synchronized List<Map<String, Object>> definitions(String accountId) {
        List<Map<String, Object>> out = new ArrayList<>();
        BUILT_INS.forEach(builtIn -> out.add(definitionBody(accountId, builtIn)));
        String prefix = key(accountId) + "/" + DEFINITIONS.toLowerCase(Locale.ROOT) + "/";
        for (String key : store.keys()) {
            if (key.startsWith(prefix)) {
                store.get(key).ifPresent(stored -> out.add(customBody(stored.metadata())));
            }
        }
        return out;
    }

    /** The definition {@code name} of the account {@code accountId}, built-in or custom. */
    public synchronized Optional<Map<String, Object>> definition(String accountId, String name) {
        Optional<BuiltIn> builtIn = builtIn(name);
        if (builtIn.isPresent()) {
            return Optional.of(definitionBody(accountId, builtIn.get()));
        }
        return store.get(key(accountId + "/" + DEFINITIONS + "/" + name)).map(stored -> customBody(stored.metadata()));
    }

    /** Creates or replaces the custom definition {@code id}; answers it. */
    public synchronized Map<String, Object> putDefinition(String id, Custom custom) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("id", id);
        fields.put("name", id.substring(id.lastIndexOf('/') + 1));
        fields.put("roleName", custom.roleName());
        fields.put("assignableScopes", String.join("\n", custom.assignableScopes()));
        fields.put("dataActions", String.join("\n", custom.dataActions()));
        fields.put("notDataActions", String.join("\n", custom.notDataActions()));
        store.put(key(id), new StoredObject(key(id), new byte[0], Map.copyOf(fields), Instant.now(), null));
        return customBody(fields);
    }

    /** Deletes the custom definition {@code id}; whether it existed. An assignment to it then grants nothing. */
    public synchronized boolean deleteDefinition(String id) {
        boolean existed = store.get(key(id)).isPresent();
        store.delete(key(id));
        return existed;
    }

    /** The data actions of the definition {@code roleDefinitionId} names on {@code accountId}; none when it is gone. */
    private synchronized List<String> dataActions(String accountId, String roleDefinitionId) {
        String name = roleDefinitionId.substring(roleDefinitionId.lastIndexOf('/') + 1);
        Optional<BuiltIn> builtIn = builtIn(name);
        if (builtIn.isPresent()) {
            return builtIn.get().dataActions();
        }
        return store.get(key(accountId + "/" + DEFINITIONS + "/" + name))
                .map(stored -> lines(stored.metadata().get("dataActions"))).orElse(List.of());
    }

    private static Map<String, Object> customBody(Map<String, String> fields) {
        Map<String, Object> permission = new LinkedHashMap<>();
        permission.put("dataActions", lines(fields.get("dataActions")));
        permission.put("notDataActions", lines(fields.get("notDataActions")));
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("roleName", fields.get("roleName"));
        properties.put("type", "CustomRole");
        properties.put("assignableScopes", lines(fields.get("assignableScopes")));
        properties.put("permissions", List.of(permission));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", fields.get("id"));
        body.put("name", fields.get("name"));
        body.put("type", PREFIX + DEFINITIONS);
        body.put("properties", properties);
        return body;
    }

    private static List<String> lines(String joined) {
        return joined == null || joined.isEmpty() ? List.of() : List.of(joined.split("\n"));
    }

    /** A built-in definition as {@code SqlResources_GetSqlRoleDefinition} answers it under {@code accountId}. */
    static Map<String, Object> definitionBody(String accountId, BuiltIn builtIn) {
        Map<String, Object> permission = new LinkedHashMap<>();
        permission.put("dataActions", builtIn.dataActions());
        permission.put("notDataActions", List.of());
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("roleName", builtIn.roleName());
        properties.put("type", "BuiltInRole");
        properties.put("assignableScopes", List.of(accountId));
        properties.put("permissions", List.of(permission));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", accountId + "/" + DEFINITIONS + "/" + builtIn.guid());
        body.put("name", builtIn.guid());
        body.put("type", PREFIX + DEFINITIONS);
        body.put("properties", properties);
        return body;
    }

    // ── Assignments ──────────────────────────────────────────────────────────

    /** The assignment {@code id} names, as {@code SqlResources_GetSqlRoleAssignment} answers it. */
    public synchronized Optional<Map<String, Object>> assignment(String id) {
        return store.get(key(id)).map(stored -> body(stored.metadata()));
    }

    /** Whether the account {@code accountId} has the definition {@code roleDefinitionId} names. */
    public synchronized boolean hasDefinition(String accountId, String roleDefinitionId) {
        return definition(accountId, roleDefinitionId.substring(roleDefinitionId.lastIndexOf('/') + 1)).isPresent();
    }

    /** The assignments of the account {@code accountId}. */
    public synchronized List<Map<String, Object>> assignments(String accountId) {
        return stored(accountId).stream().map(CosmosDataRoles::body).toList();
    }

    private synchronized List<Map<String, String>> stored(String accountId) {
        String prefix = key(accountId) + "/" + ASSIGNMENTS.toLowerCase(Locale.ROOT) + "/";
        List<Map<String, String>> out = new ArrayList<>();
        for (String key : store.keys()) {
            if (key.startsWith(prefix)) {
                store.get(key).ifPresent(stored -> out.add(stored.metadata()));
            }
        }
        return out;
    }

    /** Creates or replaces the assignment {@code id}; answers it. */
    public synchronized Map<String, Object> putAssignment(String id, String roleDefinitionId, String scope,
                                                          String principalId) {
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("id", id);
        fields.put("name", id.substring(id.lastIndexOf('/') + 1));
        fields.put("roleDefinitionId", roleDefinitionId);
        fields.put("scope", scope);
        fields.put("principalId", principalId);
        store.put(key(id), new StoredObject(key(id), new byte[0], Map.copyOf(fields), Instant.now(), null));
        return body(fields);
    }

    /** Deletes the assignment {@code id}; whether it existed. */
    public synchronized boolean deleteAssignment(String id) {
        boolean existed = store.get(key(id)).isPresent();
        store.delete(key(id));
        return existed;
    }

    /** Drops every assignment of the account {@code accountId}, deleted with it. */
    public synchronized void forgetAccount(String accountId) {
        String prefix = key(accountId) + "/";
        store.keys().stream().filter(key -> key.startsWith(prefix)).toList().forEach(store::delete);
    }

    @Override
    public synchronized void clear() {
        store.clear();
    }

    // ── Evaluation ───────────────────────────────────────────────────────────

    /**
     * Whether {@code principalId} of {@code tenantId}, or a group it belongs to, holds {@code need} on the account
     * {@code accountId}: at the scope it is needed at or one above it, or at any scope when the need says so.
     */
    public boolean allows(String accountId, String tenantId, String principalId, Need need) {
        List<DataGrant> grants = new ArrayList<>();
        for (Map<String, String> assignment : stored(accountId)) {
            if (need.anyScope() || covers(relativeScope(accountId, assignment.get("scope")), need.scope())) {
                grants.add(new DataGrant(assignment.get("principalId"),
                        dataActions(accountId, assignment.get("roleDefinitionId")), List.of()));
            }
        }
        return evaluator.anyGrantAllows(tenantId, principalId, grants, need.dataAction());
    }

    /**
     * The data action and scope a data operation needs. Learn names the actions; it does not say which one reads an
     * item feed (here {@code executeQuery}, or {@code readChangeFeed} with {@code A-IM: Incremental feed}), patches an
     * item ({@code items/replace}) or runs a transactional batch ({@code items/create}): with the two built-in roles
     * the choice changes no answer but a read-only batch's.
     */
    static Need need(AzureRequest req, String path) {
        List<String> segments = Arrays.stream(path.split("/")).filter(s -> !s.isEmpty()).toList();
        String method = req.method().toUpperCase(Locale.ROOT);
        if (segments.isEmpty()) {
            return new Need(READ_METADATA, "/", true);
        }
        if (segments.size() < 4) {
            // The account's database feed, a database, its container feed: metadata at the account or the database.
            return new Need(READ_METADATA, segments.size() < 2 ? "/" : "/dbs/" + segments.get(1));
        }
        String container = "/dbs/" + segments.get(1) + "/colls/" + segments.get(3);
        if (segments.size() == 4) {
            return new Need(READ_METADATA, container);
        }
        String type = segments.get(4).toLowerCase(Locale.ROOT);
        boolean single = segments.size() >= 6;
        String action = switch (type) {
            case "docs" -> itemAction(req, method, single);
            case "sprocs" -> "POST".equals(method) && single ? "executeStoredProcedure" : null;
            case "conflicts" -> "manageConflicts";
            default -> null;
        };
        return action == null ? new Need(READ_METADATA, container) : new Need(CONTAINERS + action, container);
    }

    private static String itemAction(AzureRequest req, String method, boolean single) {
        return switch (method) {
            case "GET", "HEAD" -> single ? "items/read"
                    : header(req, "A-IM").equalsIgnoreCase("Incremental feed") ? "readChangeFeed" : "executeQuery";
            case "PUT", "PATCH" -> "items/replace";
            case "DELETE" -> "items/delete";
            default -> {
                if ("True".equalsIgnoreCase(header(req, "x-ms-documentdb-isquery"))
                        || "True".equalsIgnoreCase(header(req, "x-ms-cosmos-is-query-plan-request"))
                        || "application/query+json".equalsIgnoreCase(header(req, "Content-Type"))) {
                    yield "executeQuery";
                }
                yield "True".equalsIgnoreCase(header(req, "x-ms-documentdb-is-upsert")) ? "items/upsert"
                        : "items/create";
            }
        };
    }

    /** Whether an assignment at {@code assigned} covers {@code needed}: the same scope or one under it. */
    private static boolean covers(String assigned, String needed) {
        return assigned.equals("/") || needed.equals(assigned) || needed.startsWith(assigned + "/");
    }

    /** An assignment's scope relative to the account: {@code /}, {@code /dbs/{db}} or {@code /dbs/{db}/colls/{c}}. */
    static String relativeScope(String accountId, String scope) {
        String relative = scope.regionMatches(true, 0, accountId, 0, accountId.length())
                ? scope.substring(accountId.length()) : scope;
        if (relative.endsWith("/")) {
            relative = relative.substring(0, relative.length() - 1);
        }
        return relative.isEmpty() ? "/" : relative.startsWith("/") ? relative : "/" + relative;
    }

    private static Map<String, Object> body(Map<String, String> fields) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("roleDefinitionId", fields.get("roleDefinitionId"));
        properties.put("scope", fields.get("scope"));
        properties.put("principalId", fields.get("principalId"));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", fields.get("id"));
        body.put("name", fields.get("name"));
        body.put("type", PREFIX + ASSIGNMENTS);
        body.put("properties", properties);
        return body;
    }

    private static String key(String id) {
        String lower = id.toLowerCase(Locale.ROOT);
        return lower.startsWith("/") ? lower.substring(1) : lower;
    }

    private static String header(AzureRequest req, String name) {
        String value = req.headers() == null ? null : req.headers().getHeaderString(name);
        return value == null ? "" : value;
    }
}
