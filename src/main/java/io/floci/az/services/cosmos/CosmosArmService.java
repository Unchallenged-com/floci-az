package io.floci.az.services.cosmos;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.RequestUrls;
import io.floci.az.core.arm.ArmErrors;
import io.floci.az.core.arm.ArmJson;
import io.floci.az.core.arm.ArmPaths;
import io.floci.az.core.arm.ArmResourceId;
import io.floci.az.core.arm.ArmResourceStore;
import io.floci.az.core.arm.ArmResources;
import io.floci.az.core.arm.ArmScope;
import io.floci.az.core.arm.GlobalNameSource;
import io.floci.az.core.arm.StoreIndexSource;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.cloud.CloudDefaults;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.cloud.CloudSuffix;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.cosmos.CosmosHandler.ContainerWrite;
import io.floci.az.services.cosmos.CosmosHandler.Refusal;
import io.floci.az.services.managedidentity.ArmIdentities;
import io.floci.core.lifecycle.Resettable;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ThreadLocalRandom;

/**
 * The {@code Microsoft.DocumentDB} management plane: database accounts and their NoSQL (SQL API) databases and
 * containers.
 *
 * <pre>
 *   PUT/GET/PATCH/DELETE .../databaseAccounts/{a}           GET .../databaseAccounts (resource group or subscription)
 *   POST                 .../databaseAccounts/{a}/listKeys | readonlykeys | listConnectionStrings | regenerateKey
 *   GET                  .../databaseAccounts/{a}/readonlykeys
 *   PUT/GET/DELETE       .../databaseAccounts/{a}/sqlDatabases/{db}                  GET .../sqlDatabases
 *   PUT/GET/DELETE       .../sqlDatabases/{db}/containers/{c}                         GET .../containers
 *   PUT/GET              .../sqlDatabases/{db}[/containers/{c}]/throughputSettings/default
 *   PUT/GET/DELETE       .../databaseAccounts/{a}/sqlRoleDefinitions/{id}            GET .../sqlRoleDefinitions
 *   PUT/GET/DELETE       .../databaseAccounts/{a}/sqlRoleAssignments/{id}            GET .../sqlRoleAssignments
 *   HEAD                 /providers/Microsoft.DocumentDB/databaseAccountNames/{a}
 *   GET                  /subscriptions/{sub}/providers/Microsoft.DocumentDB/locations/{l}/operationsStatus/{id}
 *   GET                  {written resource or action}/operationResults/{id}
 * </pre>
 *
 * <p>How floci-az departs from Azure:
 * <ul>
 *   <li>Every write is long-running in Azure, and answers as 2025 and 2026 recordings do: {@code 202
 *       {"status": "Enqueued"}}, or for an account PUT and PATCH {@code 200} with the account {@code Creating} or
 *       {@code Updating}, with {@code Azure-AsyncOperation} ({@code locations/{l}/operationsStatus/{id}}) and
 *       {@code Location} ({@code .../operationResults/{id}}). floci-az finishes the write before answering, so the
 *       status reads {@code Succeeded} at once, and the result answers the written resource (the REST spec's final
 *       state), {@code {"status": "Succeeded"}} for a key regeneration and a role delete, {@code 204} for a
 *       database or container delete, and {@code 200} with no body for an account delete, whose result sits under
 *       {@code locations/{l}/operationResults/{id}}.</li>
 *   <li>An ARM account is the data-plane account of the same name, served at {@code /{account}-cosmos/}, which is
 *       the {@code documentEndpoint} every location answers. Its databases and containers are the data plane's own
 *       records, so one created through either plane is seen by the other. Only what the data plane does not model
 *       (the options of a PUT, the partition key version it was sent, throughput) is kept beside them.</li>
 *   <li>An account's primary key starts as the well-known Cosmos DB emulator key; its other keys are random
 *       ({@link CosmosAccountKeys}). The data plane checks them only under {@code strict-cosmos-keys}.</li>
 *   <li>Throughput is stored, never enforced. An account created serverless has none, as in Azure.</li>
 *   <li>Only the NoSQL API is served: an account of another kind is stored and answered, but its Mongo, Cassandra,
 *       Gremlin and Table resources are not.</li>
 * </ul>
 */
@ApplicationScoped
public class CosmosArmService implements StoreIndexSource, GlobalNameSource, Resettable {

    private static final Logger LOG = Logger.getLogger(CosmosArmService.class);

    /**
     * The backend of the ARM resources, apart from the data plane's: the account lookups walk every key of their
     * backend, which in the data plane's would be every document. It follows the Cosmos storage mode.
     */
    static final String STORE = "cosmos-arm";
    private static final String PROVIDER = CosmosArmSurface.NAMESPACE + "/";

    /** The {@code type} each resource answers with, spelled as Azure spells it. */
    private static final String ACCOUNT_TYPE = PROVIDER + "databaseAccounts";
    private static final String SQL_DATABASE_TYPE = ACCOUNT_TYPE + "/sqlDatabases";
    private static final String SQL_CONTAINER_TYPE = SQL_DATABASE_TYPE + "/containers";
    /** The body of a long-running write's {@code 202}, and of its status and of a delete's result once done. */
    private static final Map<String, Object> ENQUEUED = Map.of("status", "Enqueued");
    private static final Map<String, Object> SUCCEEDED = Map.of("status", "Succeeded");
    private static final String THROUGHPUT = "throughputSettings";
    private static final String THROUGHPUT_NAME = "default";

    /**
     * The well-known key of the Cosmos DB emulator, every account's primary key until it is regenerated: what Azure's
     * own emulator documents, and what the SDKs' samples carry.
     */
    public static final String EMULATOR_KEY =
            "C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==";

    /** What an account answers for a property its PUT did not send: the defaults of a new Azure account. */
    private static final Map<String, Object> ACCOUNT_DEFAULTS = defaults();
    /** The properties an account computes, never taken from a request. */
    private static final Set<String> COMPUTED = Set.of("provisioningState", "documentEndpoint", "writeLocations",
            "readLocations", "failoverPolicies", "instanceId", "keysMetadata");
    private static final String MINIMUM_THROUGHPUT = "400";
    /** Marks the settings of a container ARM created, whose partition key version is the one its create sent. */
    private static final String ARM_CREATED = "armCreated";

    private static final Set<String> READS = Set.of("GET", "HEAD");

    private final Object writes = new Object();
    private final EmulatorConfig config;
    private final CloudDefaults defaults;
    private final CosmosHandler dataPlane;
    private final ArmIdentities identities;
    private final CosmosAccountKeys keys;
    private final CosmosDataRoles roles;
    private final AzureDirectory directory;
    private final ArmResourceStore<Map<String, Object>> accounts;
    /** What database and container PUTs sent that the data plane does not keep. */
    private final ChildSettings settings;
    private final CosmosOperations operations = new CosmosOperations();

    @Inject
    public CosmosArmService(EmulatorConfig config, StorageFactory storageFactory, CloudDefaults defaults,
                            CosmosHandler dataPlane, ArmIdentities identities, CosmosAccountKeys keys,
                            CosmosDataRoles roles, AzureDirectory directory) {
        this.config = config;
        this.keys = keys;
        this.roles = roles;
        this.directory = directory;
        this.identities = identities;
        this.defaults = defaults;
        this.dataPlane = dataPlane;
        this.accounts = store(storageFactory, CosmosArmSurface.ACCOUNTS);
        this.settings = new ChildSettings(storageFactory.create(STORE));
    }

    private static ArmResourceStore<Map<String, Object>> store(StorageFactory factory, String typePath) {
        return ArmResourceStore.create(factory, STORE, PROVIDER + typePath, documentType(),
                CosmosArmService::idOf, key -> false);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Class<Map<String, Object>> documentType() {
        return (Class) Map.class;
    }

    private static String idOf(Map<String, Object> document) {
        return String.valueOf(document.get("id"));
    }

    /** Serves one request under {@code /providers/Microsoft.DocumentDB/}. */
    public Response handle(AzureRequest req) {
        try {
            if (READS.contains(req.method().toUpperCase(Locale.ROOT))) {
                return route(req);
            }
            // A write checks its parent account and then writes under it: an account delete in between would purge
            // the account's data first and leave the write's behind, so writes and deletes take turns.
            synchronized (writes) {
                return route(req);
            }
        } catch (ArmJson.InvalidBodyException e) {
            return badRequest("The request content was invalid and could not be deserialized.");
        } catch (Invalid e) {
            return badRequest(e.getMessage());
        } catch (Refused e) {
            return e.response();
        } catch (Refusal e) {
            return ArmErrors.error(e.status(), e.status() == 404 ? "NotFound" : "BadRequest", e.getMessage());
        }
    }

    // ── Routing ──────────────────────────────────────────────────────────────

    private Response route(AzureRequest req) {
        String resource = withoutQuery(req.resourcePath());
        String path = resource.startsWith("/") ? resource : "/" + resource;
        String method = req.method().toUpperCase(Locale.ROOT);
        List<String> tail = segments(ArmPaths.afterProvider(path, CosmosArmSurface.NAMESPACE, ""));

        if (tail.size() == 2 && tail.getFirst().equalsIgnoreCase("databaseAccountNames")) {
            return "HEAD".equals(method) || "GET".equals(method) ? nameExists(tail.get(1)) : methodNotAllowed();
        }
        boolean operationStatus = tail.size() == 4 && tail.getFirst().equalsIgnoreCase("locations")
                && tail.get(2).equalsIgnoreCase("operationsStatus");
        // A resource's operation results sit where a child type would; regenerateKey's under the action.
        boolean operationResult = tail.size() > 2 && tail.get(tail.size() - 2).equalsIgnoreCase("operationResults")
                && (tail.size() % 2 == 0 || tail.size() == 5 && tail.get(2).equalsIgnoreCase("regenerateKey"));
        if (operationStatus || operationResult) {
            return "GET".equals(method) ? operation(req, tail.getLast(), operationStatus) : methodNotAllowed();
        }
        if (tail.isEmpty() || !tail.getFirst().equalsIgnoreCase(CosmosArmSurface.ACCOUNTS)) {
            return unknownPath(tail);
        }

        String action = null;
        String resourcePath = path;
        String last = tail.getLast();
        if (tail.size() == 3 && isAccountAction(last)) {
            action = last.toLowerCase(Locale.ROOT);
            resourcePath = path.substring(0, path.length() - last.length() - 1);
        }
        Optional<ArmResourceId> parsed = ArmResourceId.parse(resourcePath);
        if (parsed.isEmpty() || parsed.get().subscriptionId() == null) {
            return unknownPath(tail);
        }
        ArmResourceId id = parsed.get();
        String kind = String.join("/", id.types()).toLowerCase(Locale.ROOT);
        boolean collection = id.isCollection();

        if (kind.equals("databaseaccounts") && collection) {
            return "GET".equals(method) ? listAccounts(req) : methodNotAllowed();
        }
        if (id.resourceGroup() == null) {
            return ArmErrors.notFound("The Resource '" + id.typePath() + "' was not found.");
        }
        if (kind.equals("databaseaccounts")) {
            if (action != null) {
                return accountAction(req, id, action, method);
            }
            return switch (method) {
                case "PUT" -> putAccount(req, id);
                case "GET" -> accounts.get(id).map(stored -> ok(accountBody(req, stored.value())))
                        .orElseGet(() -> notFound(id, "databaseAccounts"));
                case "PATCH" -> patchAccount(req, id);
                case "DELETE" -> deleteAccount(req, id);
                default -> methodNotAllowed();
            };
        }

        ArmResourceId accountId = accountId(id);
        Optional<Map<String, Object>> account = accounts.get(accountId).map(ArmResourceStore.Stored::value);
        if (account.isEmpty()) {
            return parentNotFound(id, accountId);
        }
        Scope scope = new Scope(req, account.get(), id, collection, method);
        return switch (kind) {
            case "databaseaccounts/sqldatabases" -> sqlDatabases(scope);
            case "databaseaccounts/sqldatabases/containers" -> sqlContainers(scope);
            case "databaseaccounts/sqldatabases/throughputsettings" -> databaseThroughput(scope);
            case "databaseaccounts/sqldatabases/containers/throughputsettings" -> containerThroughput(scope);
            case "databaseaccounts/sqlroledefinitions" -> sqlRoleDefinitions(scope);
            case "databaseaccounts/sqlroleassignments" -> sqlRoleAssignments(scope);
            default -> unknownPath(tail);
        };
    }

    private static boolean isAccountAction(String segment) {
        return segment.equalsIgnoreCase("listKeys") || segment.equalsIgnoreCase("readonlykeys")
                || segment.equalsIgnoreCase("listConnectionStrings") || segment.equalsIgnoreCase("regenerateKey");
    }

    /**
     * What a child request addresses: the stored account, the request id, whether it lists a collection, and the
     * method. {@link #dataAccount()} is the data-plane account the databases live in.
     */
    private record Scope(AzureRequest req, Map<String, Object> account, ArmResourceId id, boolean collection,
                         String method) {

        String dataAccount() {
            return dataPlaneAccount(String.valueOf(account.get("name")));
        }

        /** The name segment at {@code index}: 0 the account, 1 the database, 2 the container. */
        String name(int index) {
            return id.names().get(index);
        }

        /** The id of the resource the request names, under the stored account's casing. */
        String childId(String... segments) {
            return account.get("id") + "/" + String.join("/", segments);
        }
    }

    /** The data plane names an account in lowercase, as Azure's DNS label does. */
    static String dataPlaneAccount(String armName) {
        return armName.toLowerCase(Locale.ROOT);
    }

    // ── Accounts ─────────────────────────────────────────────────────────────

    /**
     * What the data plane checks of an ARM account: its id, the tenant of its subscription, and whether
     * {@code disableLocalAuth} is set.
     */
    public record AccountAccess(String id, String tenantId, boolean localAuthDisabled) {
    }

    /**
     * The settings of the ARM account served as {@code dataAccount}, in any case: on Azure it is a host name, which DNS
     * reads case-insensitively. Empty for an account only the data plane has.
     */
    public Optional<AccountAccess> accountAccess(String dataAccount) {
        String wanted = dataPlaneAccount(dataAccount);
        return accounts.all().stream().map(ArmResourceStore.Stored::value)
                .filter(account -> dataPlaneAccount(String.valueOf(account.get("name"))).equals(wanted))
                .findFirst()
                .map(account -> {
                    String id = idOf(account);
                    String subscription = ArmResourceId.parse(id).map(ArmResourceId::subscriptionId).orElse("");
                    boolean disabled = Boolean.TRUE.equals(ArmJson.cast(account.get("properties"))
                            .get("disableLocalAuth"));
                    return new AccountAccess(id, directory.tenantOfSubscription(subscription), disabled);
                });
    }

    /**
     * {@code DatabaseAccounts_CreateOrUpdate}: the body replaces the account; its creation time and instance id stay.
     * Azure answers {@code 200} for a create too.
     */
    private Response putAccount(AzureRequest req, ArmResourceId id) {
        Map<String, Object> body = ArmJson.parseBodyStrict(req);
        String location = location(req, body);
        Map<String, Object> properties = sentProperties(body.get("properties"), cloud(req), location);
        refuseMalformedIdentity(body);

        ArmResourceStore.Written<Map<String, Object>> written = accounts.createOrUpdate(id, existing -> {
            existing.ifPresent(stored -> refuseLocationChange(stored, location));
            Map<String, Object> account = new LinkedHashMap<>();
            account.put("id", existing.map(CosmosArmService::idOf).orElse(id.id()));
            account.put("name", existing.map(stored -> stored.get("name")).orElse(id.name()));
            account.put("location", location);
            account.put("kind", ArmJson.string(body, "kind", "GlobalDocumentDB"));
            account.put("tags", new LinkedHashMap<>(ArmJson.cast(body.get("tags"))));
            Map<String, Object> identity = identities.resolve(body.get("identity"),
                    existing.map(stored -> ArmJson.cast(stored.get("identity"))).orElse(null), req.scope());
            if (identity != null) {
                account.put("identity", identity);
            }
            account.put("properties", properties);
            account.put("instanceId", existing.map(stored -> stored.get("instanceId"))
                    .orElseGet(() -> UUID.randomUUID().toString()));
            String now = now();
            account.put("createdAt", existing.map(stored -> stored.get("createdAt")).orElse(now));
            account.put("lastModifiedAt", now);
            return account;
        });
        LOG.infov("ARM: {0} Cosmos DB account {1}", written.created() ? "created" : "updated", id.id());
        return accountWritten(req, written.stored().value(), written.created() ? "Creating" : "Updating");
    }

    /**
     * {@code 200} with the account {@code provisioningState} names, and the headers of its long-running operation,
     * as 2025 and 2026 recordings answer a create, a replace and an update: the result URL under the account
     * answers the account, the REST spec's final state.
     */
    private Response accountWritten(AzureRequest req, Map<String, Object> account, String provisioningState) {
        Map<String, Object> finished = accountBody(req, account);
        Map<String, Object> answered = new LinkedHashMap<>(finished);
        Map<String, Object> properties = new LinkedHashMap<>(ArmJson.cast(finished.get("properties")));
        properties.put("provisioningState", provisioningState);
        answered.put("properties", properties);
        return longRunning(req, account, 200, answered, idOf(account), 200, finished);
    }

    /** {@code DatabaseAccounts_Update}: tags and identity replace the account's; properties merge key by key. */
    private Response patchAccount(AzureRequest req, ArmResourceId id) {
        Map<String, Object> body = ArmJson.parseBodyStrict(req);
        refuseMalformedIdentity(body);
        return accounts.update(id, account -> {
                    Map<String, Object> updated = new LinkedHashMap<>(account);
                    if (body.containsKey("tags")) {
                        updated.put("tags", new LinkedHashMap<>(ArmJson.cast(body.get("tags"))));
                    }
                    if (body.containsKey("identity")) {
                        Map<String, Object> identity = identities.resolve(body.get("identity"),
                                ArmJson.cast(account.get("identity")), req.scope());
                        if (identity == null) {
                            updated.remove("identity");
                        } else {
                            updated.put("identity", identity);
                        }
                    }
                    if (body.get("properties") instanceof Map<?, ?>) {
                        Map<String, Object> properties = new LinkedHashMap<>(ArmJson.cast(account.get("properties")));
                        properties.putAll(sentProperties(body.get("properties"), cloud(req),
                                String.valueOf(account.get("location"))));
                        updated.put("properties", properties);
                    }
                    updated.put("lastModifiedAt", now());
                    return updated;
                })
                .map(stored -> accountWritten(req, stored.value(), "Updating"))
                .orElseGet(() -> notFound(id, "databaseAccounts"));
    }

    /**
     * {@code DatabaseAccounts_Delete}: removes the account with its databases, containers and documents, before the
     * {@code 202} of its long-running operation, whose result sits under the account's location and answers
     * {@code 200} with no body, as a 2026 recording does. {@code 204} for an account that is not there.
     */
    private Response deleteAccount(AzureRequest req, ArmResourceId id) {
        Optional<ArmResourceStore.Stored<Map<String, Object>>> found = accounts.get(id);
        if (found.isPresent()) {
            Map<String, Object> account = found.get().value();
            ArmResourceId stored = ArmResourceId.parse(idOf(account)).orElseThrow();
            dataPlane.dropAccount(dataPlaneAccount(String.valueOf(account.get("name"))));
            settings.deleteAccount(dataPlaneAccount(String.valueOf(account.get("name"))));
            keys.forget(dataPlaneAccount(String.valueOf(account.get("name"))));
            roles.forgetAccount(idOf(account));
            accounts.delete(id);
            LOG.infov("ARM: deleted Cosmos DB account {0}", idOf(account));
            return longRunning(req, account, 202, ENQUEUED, locationPath(account), 200, null);
        }
        return Response.noContent().build();
    }

    /** The accounts of the request's subscription, or of its resource group when it names one. */
    private Response listAccounts(AzureRequest req) {
        List<Map<String, Object>> value = scope(req)
                .map(scope -> accounts.list(scope).stream().map(stored -> accountBody(req, stored.value())).toList())
                .orElse(List.of());
        return ok(Map.of("value", value));
    }

    /**
     * {@code DatabaseAccounts_CheckNameExists}: {@code 200} when an account in any subscription holds the name,
     * {@code 404} when none does. Neither answer has a body.
     */
    private Response nameExists(String name) {
        boolean taken = accounts.all().stream()
                .anyMatch(stored -> name.equalsIgnoreCase(String.valueOf(stored.value().get("name"))));
        return Response.status(taken ? 200 : 404).build();
    }

    private Response accountAction(AzureRequest req, ArmResourceId id, String action, String method) {
        boolean readOnlyKeysRead = action.equals("readonlykeys") && "GET".equals(method);
        if (!"POST".equals(method) && !readOnlyKeysRead) {
            return methodNotAllowed();
        }
        Optional<Map<String, Object>> account = accounts.get(id).map(ArmResourceStore.Stored::value);
        if (account.isEmpty()) {
            return notFound(id, "databaseAccounts");
        }
        String dataAccount = dataPlaneAccount(String.valueOf(account.get().get("name")));
        return switch (action) {
            case "listkeys" -> ok(keys(dataAccount, true));
            case "readonlykeys" -> ok(keys(dataAccount, false));
            case "regeneratekey" -> regenerateKey(req, account.get(), dataAccount);
            default -> ok(Map.of("connectionStrings", connectionStrings(req, dataAccount)));
        };
    }

    // ── Long-running operations ──────────────────────────────────────────────

    /**
     * {@code 202} for a write of {@code account} Azure runs as a long-running operation, already done: the status URL
     * under the account's location, the result URL under {@code target}, both with the request's api-version, and
     * {@code result} for the result URL to answer.
     */
    private Response accepted(AzureRequest req, Map<String, Object> account, String target,
                              Map<String, Object> result) {
        return longRunning(req, account, 202, ENQUEUED, target, 200, result);
    }

    /**
     * {@code 202} for a delete under {@code account} that removed {@code target}; its result answers {@code 204}, as
     * 2026 recordings of database, container, stored procedure, trigger and function deletes do.
     */
    private Response acceptedDelete(AzureRequest req, Map<String, Object> account, String target) {
        return longRunning(req, account, 202, ENQUEUED, target, 204, null);
    }

    /**
     * A long-running write of {@code account}, already done, answered {@code status} with {@code body}: the status
     * URL under the account's location, the result URL under {@code resultParent}, both with the request's
     * api-version, and the status and body the result URL answers.
     */
    private Response longRunning(AzureRequest req, Map<String, Object> account, int status, Object body,
                                 String resultParent, int resultStatus, Map<String, Object> result) {
        String subscription = subscriptionOf(account);
        String id = operations.issue(subscription, resultStatus, result);
        String base = RequestUrls.resolveBaseUrl(req, config);
        String apiVersion = req.queryParams() == null ? null : req.queryParams().get("api-version");
        String query = apiVersion == null ? "" : "?api-version=" + apiVersion;
        return Response.status(status).entity(body).type("application/json")
                .header("Azure-AsyncOperation", base + locationPath(account) + "/operationsStatus/" + id + query)
                .header("Location", base + resultParent + "/operationResults/" + id + query)
                .build();
    }

    private static String subscriptionOf(Map<String, Object> account) {
        return ArmResourceId.parse(idOf(account)).map(ArmResourceId::subscriptionId).orElse("");
    }

    /** {@code /subscriptions/{s}/providers/Microsoft.DocumentDB/locations/{l}}, {@code l} the account's location. */
    private static String locationPath(Map<String, Object> account) {
        String location = String.valueOf(account.get("location")).replace(" ", "").toLowerCase(Locale.ROOT);
        return "/subscriptions/" + subscriptionOf(account) + "/providers/" + CosmosArmSurface.NAMESPACE
                + "/locations/" + location;
    }

    /** An operation's status ({@code Succeeded}) or its result; {@code 404} for one this service did not issue. */
    private Response operation(AzureRequest req, String id, boolean status) {
        String subscription = scope(req).map(ArmScope::subscription).orElse("");
        return operations.get(subscription, id)
                .map(found -> status ? ok(SUCCEEDED) : found.result() == null
                        ? Response.status(found.resultStatus()).build()
                        : Response.status(found.resultStatus()).entity(found.result()).type("application/json")
                                .build())
                .orElseGet(() -> ArmErrors.notFound("The operation '" + id + "' was not found."));
    }

    // ── Data-plane roles ─────────────────────────────────────────────────────

    /**
     * {@code SqlResources_ListSqlRoleDefinitions}, {@code Get}, {@code CreateUpdate} and {@code Delete}: the two
     * built-in definitions and the account's custom ones ({@link CosmosDataRoles}). A PUT and a delete answer
     * {@code 202} ({@link #accepted}), a delete {@code 204} when there was none. The built-in definitions are neither
     * replaced nor deleted.
     */
    private Response sqlRoleDefinitions(Scope scope) {
        String accountId = idOf(scope.account());
        if (scope.collection()) {
            return "GET".equals(scope.method()) ? ok(Map.of("value", roles.definitions(accountId)))
                    : methodNotAllowed();
        }
        String name = scope.name(1);
        if (!"GET".equals(scope.method()) && CosmosDataRoles.builtIn(name).isPresent()) {
            return methodNotAllowed();
        }
        String id = scope.childId(CosmosDataRoles.DEFINITIONS, name);
        return switch (scope.method()) {
            case "PUT" -> accepted(scope.req(), scope.account(), id, roles.putDefinition(id, customDefinition(scope)));
            case "GET" -> roles.definition(accountId, name).map(CosmosArmService::ok)
                    .orElseGet(() -> roleNotFound("Definition", name));
            case "DELETE" -> roles.deleteDefinition(id) ? accepted(scope.req(), scope.account(), id, SUCCEEDED)
                    : Response.noContent().build();
            default -> methodNotAllowed();
        };
    }

    /**
     * The custom definition a PUT sends: {@code properties.roleName}, {@code assignableScopes} (a trailing slash
     * dropped, as a 2025 recording answers the account's id sent with one) and the data actions of
     * {@code permissions}.
     */
    private static CosmosDataRoles.Custom customDefinition(Scope scope) {
        Map<String, Object> properties = ArmJson.cast(ArmJson.parseBodyStrict(scope.req()).get("properties"));
        String roleName = ArmJson.string(properties, "roleName", "");
        List<String> assignableScopes = strings(properties.get("assignableScopes")).stream()
                .map(assignable -> assignable.length() > 1 && assignable.endsWith("/")
                        ? assignable.substring(0, assignable.length() - 1) : assignable)
                .toList();
        List<String> dataActions = new ArrayList<>();
        List<String> notDataActions = new ArrayList<>();
        if (properties.get("permissions") instanceof List<?> permissions) {
            for (Object permission : permissions) {
                dataActions.addAll(strings(ArmJson.cast(permission).get("dataActions")));
                notDataActions.addAll(strings(ArmJson.cast(permission).get("notDataActions")));
            }
        }
        if (roleName.isEmpty() || assignableScopes.isEmpty() || dataActions.isEmpty()) {
            throw new Invalid("A role definition needs properties.roleName, properties.assignableScopes and the"
                    + " dataActions of properties.permissions.");
        }
        return new CosmosDataRoles.Custom(roleName, assignableScopes, dataActions, notDataActions);
    }

    private static List<String> strings(Object values) {
        List<String> out = new ArrayList<>();
        if (values instanceof List<?> list) {
            list.stream().filter(Objects::nonNull).map(String::valueOf).forEach(out::add);
        }
        return out;
    }

    /**
     * {@code SqlResources_CreateUpdateSqlRoleAssignment}, {@code Get}, {@code List} and {@code Delete}: a PUT
     * answers {@code 202} ({@link #accepted}), a delete too, or {@code 204} when there was none.
     */
    private Response sqlRoleAssignments(Scope scope) {
        String accountId = idOf(scope.account());
        if (scope.collection()) {
            return "GET".equals(scope.method()) ? ok(Map.of("value", roles.assignments(accountId)))
                    : methodNotAllowed();
        }
        String id = scope.childId(CosmosDataRoles.ASSIGNMENTS, scope.name(1));
        return switch (scope.method()) {
            case "PUT" -> putSqlRoleAssignment(scope, id);
            case "GET" -> roles.assignment(id).map(CosmosArmService::ok)
                    .orElseGet(() -> roleNotFound("Assignment", scope.name(1)));
            case "DELETE" -> roles.deleteAssignment(id) ? accepted(scope.req(), scope.account(), id, SUCCEEDED)
                    : Response.noContent().build();
            default -> methodNotAllowed();
        };
    }

    private Response putSqlRoleAssignment(Scope scope, String id) {
        Map<String, Object> properties = ArmJson.cast(ArmJson.parseBodyStrict(scope.req()).get("properties"));
        String definition = ArmJson.string(properties, "roleDefinitionId", "");
        String principal = ArmJson.string(properties, "principalId", "");
        String assignedScope = ArmJson.string(properties, "scope", "");
        if (definition.isEmpty() || principal.isEmpty() || assignedScope.isEmpty()) {
            throw new Invalid("A role assignment needs properties.roleDefinitionId, properties.scope and"
                    + " properties.principalId.");
        }
        if (!roles.hasDefinition(idOf(scope.account()), definition)) {
            throw new Invalid("The role definition '" + definition + "' is not one of the account's.");
        }
        Map<String, Object> assignment = roles.putAssignment(id, definition, assignedScope, principal);
        return accepted(scope.req(), scope.account(), id, assignment);
    }

    /** {@code DatabaseAccounts_ListKeys} with the read-write keys, {@code ListReadOnlyKeys} without. */
    private Map<String, Object> keys(String dataAccount, boolean readWrite) {
        Map<String, Object> listed = new LinkedHashMap<>();
        keys.keys(dataAccount).forEach((kind, value) -> {
            if (readWrite || kind.readOnly()) {
                listed.put(kind.property(), value);
            }
        });
        return listed;
    }

    /**
     * {@code DatabaseAccounts_RegenerateKey}: replaces the key {@code keyKind} names, before the {@code 202} of its
     * long-running operation, whose result reads {@code Succeeded}.
     */
    private Response regenerateKey(AzureRequest req, Map<String, Object> account, String dataAccount) {
        Object keyKind = ArmJson.parseBodyStrict(req).get("keyKind");
        Optional<CosmosAccountKeys.Kind> kind = CosmosAccountKeys.Kind.of(keyKind == null ? null : keyKind.toString());
        if (kind.isEmpty()) {
            throw new Invalid("keyKind must be one of primary, secondary, primaryReadonly, secondaryReadonly.");
        }
        keys.regenerate(dataAccount, kind.get());
        return accepted(req, account, idOf(account) + "/regenerateKey", SUCCEEDED);
    }

    /** {@code DatabaseAccounts_ListConnectionStrings}: the four SQL connection strings, as Azure describes them. */
    private List<Map<String, Object>> connectionStrings(AzureRequest req, String dataAccount) {
        String endpoint = CosmosHandler.accountEndpoint(req, dataAccount);
        Map<CosmosAccountKeys.Kind, String> current = keys.keys(dataAccount);
        List<Map<String, Object>> strings = new ArrayList<>();
        for (Object[] entry : new Object[][] {
                {"Primary SQL Connection String", "Primary", CosmosAccountKeys.Kind.PRIMARY},
                {"Secondary SQL Connection String", "Secondary", CosmosAccountKeys.Kind.SECONDARY},
                {"Primary Read-Only SQL Connection String", "PrimaryReadonly",
                    CosmosAccountKeys.Kind.PRIMARY_READONLY},
                {"Secondary Read-Only SQL Connection String", "SecondaryReadonly",
                    CosmosAccountKeys.Kind.SECONDARY_READONLY}}) {
            Map<String, Object> string = new LinkedHashMap<>();
            CosmosAccountKeys.Kind kind = (CosmosAccountKeys.Kind) entry[2];
            string.put("connectionString", "AccountEndpoint=" + endpoint + ";AccountKey=" + current.get(kind) + ";");
            string.put("description", entry[0]);
            string.put("keyKind", entry[1]);
            string.put("type", "Sql");
            strings.add(string);
        }
        return strings;
    }

    /**
     * The properties a PUT or PATCH sent, without the ones the account computes. A property sent as {@code null}
     * counts as not sent, so the default answers for it: azurerm 4.x sends {@code "backupPolicy": null} when the
     * configuration has no {@code backup} block, and cannot read a null policy back. The location names are
     * normalized, as Azure answers them.
     */
    private static Map<String, Object> sentProperties(Object sent, CloudProfile cloud, String accountLocation) {
        Map<String, Object> properties = new LinkedHashMap<>(ArmJson.cast(sent));
        properties.values().removeIf(Objects::isNull);
        COMPUTED.forEach(properties::remove);
        if (properties.get("locations") instanceof List<?> locations && !locations.isEmpty()) {
            List<Map<String, Object>> normalized = new ArrayList<>();
            Set<Integer> priorities = new HashSet<>();
            for (Object entry : locations) {
                Map<String, Object> location = new LinkedHashMap<>(ArmJson.cast(entry));
                String name = ArmJson.string(location, "locationName", accountLocation);
                location.put("locationName", CloudCatalog.normalizeLocation(cloud, name));
                if (!priorities.add(failoverPriority(location))) {
                    throw new Invalid("Each location of a database account needs its own failoverPriority.");
                }
                normalized.add(location);
            }
            // The write region is the one at priority 0: an account without one would have nowhere to write.
            if (!priorities.contains(0)) {
                throw new Invalid("One location of a database account must have failoverPriority 0, the write "
                        + "region.");
            }
            properties.put("locations", normalized);
        }
        return properties;
    }

    /** The account as Azure answers it: what was sent, the defaults for what was not, and what Azure computes. */
    private static Map<String, Object> accountBody(AzureRequest req, Map<String, Object> account) {
        String name = String.valueOf(account.get("name"));
        String endpoint = CosmosHandler.accountEndpoint(req, dataPlaneAccount(name));
        Map<String, Object> sent = ArmJson.cast(account.get("properties"));

        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("provisioningState", "Succeeded");
        properties.put("documentEndpoint", endpoint);
        ACCOUNT_DEFAULTS.forEach(properties::put);
        properties.putAll(sent);
        properties.remove("locations");

        List<Map<String, Object>> regions = regions(name, String.valueOf(account.get("location")), sent, endpoint);
        boolean multiWrite = Boolean.TRUE.equals(properties.get("enableMultipleWriteLocations"));
        properties.put("writeLocations", regions.stream()
                .filter(region -> multiWrite || ((Number) region.get("failoverPriority")).intValue() == 0).toList());
        properties.put("readLocations", regions);
        properties.put("locations", regions);
        properties.put("failoverPolicies", regions.stream().map(region -> {
            Map<String, Object> policy = new LinkedHashMap<>();
            policy.put("id", region.get("id"));
            policy.put("locationName", region.get("locationName"));
            policy.put("failoverPriority", region.get("failoverPriority"));
            return policy;
        }).toList());
        properties.put("instanceId", account.get("instanceId"));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", account.get("id"));
        body.put("name", name);
        body.put("type", ACCOUNT_TYPE);
        body.put("location", account.get("location"));
        body.put("kind", account.get("kind"));
        body.put("tags", account.get("tags"));
        if (account.get("identity") != null) {
            body.put("identity", account.get("identity"));
        }
        body.put("systemData", systemData(account));
        body.put("properties", properties);
        return body;
    }

    /**
     * The account's regions in failover order: the PUT's {@code locations}, or the account's location alone. Each
     * answers the one endpoint floci-az serves the account on.
     */
    private static List<Map<String, Object>> regions(String name, String accountLocation, Map<String, Object> sent,
                                                     String endpoint) {
        List<Map<String, Object>> requested = new ArrayList<>();
        if (sent.get("locations") instanceof List<?> locations && !locations.isEmpty()) {
            locations.forEach(entry -> requested.add(ArmJson.cast(entry)));
        } else {
            requested.add(Map.of("locationName", accountLocation, "failoverPriority", 0));
        }
        List<Map<String, Object>> regions = new ArrayList<>();
        for (Map<String, Object> location : requested) {
            String locationName = ArmJson.string(location, "locationName", accountLocation);
            Map<String, Object> region = new LinkedHashMap<>();
            region.put("id", name + "-" + locationName);
            region.put("locationName", locationName);
            region.put("documentEndpoint", endpoint);
            region.put("provisioningState", "Succeeded");
            region.put("failoverPriority", failoverPriority(location));
            region.put("isZoneRedundant", Boolean.TRUE.equals(location.get("isZoneRedundant")));
            regions.add(region);
        }
        regions.sort(Comparator.comparingInt(region -> (Integer) region.get("failoverPriority")));
        return regions;
    }

    /** A location's failover priority; one sent without any is the write region, as a single location is. */
    private static int failoverPriority(Map<String, Object> location) {
        Object priority = location.get("failoverPriority");
        if (priority == null) {
            return 0;
        }
        if (priority instanceof Number number) {
            return number.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(priority).trim());
        } catch (NumberFormatException e) {
            throw new Invalid("The failoverPriority '" + priority + "' is not a number.");
        }
    }

    private static Map<String, Object> defaults() {
        Map<String, Object> consistency = new LinkedHashMap<>();
        consistency.put("defaultConsistencyLevel", "Session");
        consistency.put("maxIntervalInSeconds", 5);
        consistency.put("maxStalenessPrefix", 100);
        Map<String, Object> periodic = new LinkedHashMap<>();
        periodic.put("backupIntervalInMinutes", 240);
        periodic.put("backupRetentionIntervalInHours", 8);
        periodic.put("backupStorageRedundancy", "Geo");

        Map<String, Object> defaults = new LinkedHashMap<>();
        defaults.put("databaseAccountOfferType", "Standard");
        defaults.put("consistencyPolicy", consistency);
        defaults.put("capabilities", List.of());
        defaults.put("ipRules", List.of());
        defaults.put("isVirtualNetworkFilterEnabled", false);
        defaults.put("virtualNetworkRules", List.of());
        defaults.put("enableAutomaticFailover", false);
        defaults.put("enableMultipleWriteLocations", false);
        defaults.put("enableFreeTier", false);
        defaults.put("enableAnalyticalStorage", false);
        defaults.put("enablePartitionMerge", false);
        defaults.put("enableBurstCapacity", false);
        defaults.put("disableKeyBasedMetadataWriteAccess", false);
        defaults.put("disableLocalAuth", false);
        defaults.put("publicNetworkAccess", "Enabled");
        defaults.put("networkAclBypass", "None");
        defaults.put("networkAclBypassResourceIds", List.of());
        defaults.put("minimalTlsVersion", "Tls12");
        defaults.put("defaultIdentity", "FirstPartyIdentity");
        defaults.put("createMode", "Default");
        defaults.put("backupPolicy", Map.of("type", "Periodic", "periodicModeProperties", periodic));
        return Map.copyOf(defaults);
    }

    /** Whether the account was created serverless, which gives its databases and containers no throughput. */
    /** A system-assigned principal is the account's own, so a misspelt identity type must not remove it. */
    private static void refuseMalformedIdentity(Map<String, Object> body) {
        ArmIdentities.malformed(body.get("identity"), "a Cosmos DB account").ifPresent(message -> {
            throw new Invalid(message);
        });
    }

    /** Serverless accounts have no throughput: one a database or container PUT sets is refused before it writes. */
    private static void refuseThroughputOnServerless(Scope scope, Optional<Map<String, Object>> sent) {
        if (sent.isPresent() && serverless(scope.account())) {
            throw new Invalid("Setting offer throughput or autopilot on a resource is not supported for serverless "
                    + "accounts.");
        }
    }

    private static boolean serverless(Map<String, Object> account) {
        Object capabilities = ArmJson.cast(account.get("properties")).get("capabilities");
        if (!(capabilities instanceof List<?> list)) {
            return false;
        }
        return list.stream().anyMatch(capability -> capability instanceof Map<?, ?> map
                && "EnableServerless".equalsIgnoreCase(String.valueOf(map.get("name"))));
    }

    // ── SQL databases ────────────────────────────────────────────────────────

    private Response sqlDatabases(Scope scope) {
        String account = scope.dataAccount();
        if (scope.collection()) {
            return "GET".equals(scope.method())
                    ? ok(Map.of("value", dataPlane.databases(account).stream()
                            .map(database -> databaseBody(scope, database)).toList()))
                    : methodNotAllowed();
        }
        String name = scope.name(1);
        return switch (scope.method()) {
            case "PUT" -> putDatabase(scope, name);
            case "GET" -> dataPlane.database(account, name).map(database -> ok(databaseBody(scope, database)))
                    .orElseGet(() -> dataPlaneNotFound("/dbs/" + name));
            case "DELETE" -> {
                if (dataPlane.database(account, name).isEmpty()) {
                    yield Response.noContent().build();
                }
                dataPlane.dropDatabase(account, name);
                settings.deleteDatabase(account, name);
                yield acceptedDelete(scope.req(), scope.account(), scope.childId("sqlDatabases", name));
            }
            default -> methodNotAllowed();
        };
    }

    /**
     * {@code SqlResources_CreateUpdateSqlDatabase}: creates the database unless it exists. Its options are kept; the
     * data plane has nothing else to change on a database.
     */
    private Response putDatabase(Scope scope, String name) {
        Map<String, Object> body = ArmJson.parseBodyStrict(scope.req());
        Map<String, Object> properties = ArmJson.cast(body.get("properties"));
        Map<String, Object> resource = ArmJson.cast(properties.get("resource"));
        Object sentId = resource.get("id");
        if (sentId != null && !name.equals(String.valueOf(sentId))) {
            throw new Invalid("The 'id' in properties.resource does not match the database name '" + name + "'.");
        }
        Optional<Map<String, Object>> sentThroughput = throughputOf(ArmJson.cast(properties.get("options")));
        refuseThroughputOnServerless(scope, sentThroughput);
        Map<String, Object> database = dataPlane.ensureDatabase(scope.dataAccount(), name);
        String key = ChildSettings.databaseKey(scope.dataAccount(), name);
        Map<String, Object> previous = settings.of(key, database);
        Map<String, Object> written = new LinkedHashMap<>();
        written.put("rid", database.get("_rid"));
        written.put("options", normalizedOptions(ArmJson.cast(properties.get("options")), sentThroughput));
        withPrevious(sentThroughput, previous.get("throughput"))
                .ifPresent(throughput -> written.put("throughput", throughput));
        settings.put(key, written);
        return accepted(scope.req(), scope.account(), scope.childId("sqlDatabases", name),
                databaseBody(scope, database));
    }

    private Map<String, Object> databaseBody(Scope scope, Map<String, Object> database) {
        String name = String.valueOf(database.get("id"));
        Map<String, Object> stored = settings.of(ChildSettings.databaseKey(scope.dataAccount(), name), database);
        Map<String, Object> resource = new LinkedHashMap<>();
        resource.put("id", name);
        dataPlaneMetadata(database, resource);
        resource.put("_colls", database.get("_colls"));
        resource.put("_users", database.get("_users"));
        return childBody(scope.childId("sqlDatabases", name), name, SQL_DATABASE_TYPE, resource, stored);
    }

    // ── SQL containers ───────────────────────────────────────────────────────

    private Response sqlContainers(Scope scope) {
        String account = scope.dataAccount();
        String database = scope.name(1);
        if (dataPlane.database(account, database).isEmpty()) {
            return parentNotFound(scope.id(), ArmResourceId.parse(scope.childId("sqlDatabases", database))
                    .orElseThrow());
        }
        if (scope.collection()) {
            return "GET".equals(scope.method())
                    ? ok(Map.of("value", dataPlane.containers(account, database).stream()
                            .map(container -> containerBody(scope, database, container)).toList()))
                    : methodNotAllowed();
        }
        String name = scope.name(2);
        return switch (scope.method()) {
            case "PUT" -> putContainer(scope, database, name);
            case "GET" -> dataPlane.container(account, database, name)
                    .map(container -> ok(containerBody(scope, database, container)))
                    .orElseGet(() -> dataPlaneNotFound("/dbs/" + database + "/colls/" + name));
            case "DELETE" -> {
                if (dataPlane.container(account, database, name).isEmpty()) {
                    yield Response.noContent().build();
                }
                dataPlane.dropContainer(account, database, name);
                settings.delete(ChildSettings.containerKey(account, database, name));
                yield acceptedDelete(scope.req(), scope.account(), containerId(scope, database, name));
            }
            default -> methodNotAllowed();
        };
    }

    /**
     * {@code SqlResources_CreateUpdateSqlContainer}: creates the container, or replaces the one that exists as the
     * data plane's replace does, refusing a changed partition key.
     */
    private Response putContainer(Scope scope, String database, String name) {
        Map<String, Object> body = ArmJson.parseBodyStrict(scope.req());
        Map<String, Object> properties = ArmJson.cast(body.get("properties"));
        Map<String, Object> resource = new LinkedHashMap<>(ArmJson.cast(properties.get("resource")));
        Object sentId = resource.get("id");
        if (sentId != null && !name.equals(String.valueOf(sentId))) {
            throw new Invalid("The 'id' in properties.resource does not match the container name '" + name + "'.");
        }
        resource.put("id", name);
        // The data plane defaults a missing partition key to /id, as old clients expect; ARM requires one.
        Object paths = ArmJson.cast(resource.get("partitionKey")).get("paths");
        if (!(paths instanceof List<?> list) || list.isEmpty()) {
            throw new Invalid("A container needs a partition key: properties.resource.partitionKey.paths is "
                    + "missing or empty.");
        }
        Optional<Map<String, Object>> sentThroughput = throughputOf(ArmJson.cast(properties.get("options")));
        refuseThroughputOnServerless(scope, sentThroughput);
        ContainerWrite written = dataPlane.putContainer(scope.dataAccount(), database, resource);

        String key = ChildSettings.containerKey(scope.dataAccount(), database, name);
        Map<String, Object> previous = settings.of(key, written.container());
        Map<String, Object> stored = new LinkedHashMap<>();
        stored.put("rid", written.container().get("_rid"));
        stored.put("options", normalizedOptions(ArmJson.cast(properties.get("options")), sentThroughput));
        // The data plane always stores partition key version 2. A container ARM created answers the version its
        // create sent, or none; one the data plane created keeps the version it answers there.
        if (written.created() || Boolean.TRUE.equals(previous.get(ARM_CREATED))) {
            stored.put(ARM_CREATED, true);
            Object sentVersion = written.created()
                    ? ArmJson.cast(resource.get("partitionKey")).get("version")
                    : previous.get("partitionKeyVersion");
            if (sentVersion != null) {
                stored.put("partitionKeyVersion", sentVersion);
            }
        }
        Object analytical = resource.containsKey("analyticalStorageTtl") ? resource.get("analyticalStorageTtl")
                : previous.get("analyticalStorageTtl");
        if (analytical != null) {
            stored.put("analyticalStorageTtl", analytical);
        }
        withPrevious(sentThroughput, previous.get("throughput"))
                .ifPresent(throughput -> stored.put("throughput", throughput));
        settings.put(key, stored);
        return accepted(scope.req(), scope.account(), containerId(scope, database, name),
                containerBody(scope, database, written.container()));
    }

    private Map<String, Object> containerBody(Scope scope, String database, Map<String, Object> container) {
        String name = String.valueOf(container.get("id"));
        String id = containerId(scope, database, name);
        Map<String, Object> stored = settings.of(ChildSettings.containerKey(scope.dataAccount(), database, name),
                container);

        Map<String, Object> resource = new LinkedHashMap<>();
        resource.put("id", name);
        Map<String, Object> partitionKey = new LinkedHashMap<>(ArmJson.cast(container.get("partitionKey")));
        if (Boolean.TRUE.equals(stored.get(ARM_CREATED))) {
            // Made through ARM: the version is the one the PUT sent, absent when it sent none.
            partitionKey.remove("version");
            if (stored.get("partitionKeyVersion") != null) {
                partitionKey.put("version", stored.get("partitionKeyVersion"));
            }
        }
        resource.put("partitionKey", partitionKey);
        for (String key : List.of("indexingPolicy", "defaultTtl", "uniqueKeyPolicy", "conflictResolutionPolicy")) {
            if (container.get(key) != null) {
                resource.put(key, container.get(key));
            }
        }
        if (stored.get("analyticalStorageTtl") != null) {
            resource.put("analyticalStorageTtl", stored.get("analyticalStorageTtl"));
        }
        dataPlaneMetadata(container, resource);
        return childBody(id, name, SQL_CONTAINER_TYPE, resource, stored);
    }

    private static String containerId(Scope scope, String database, String name) {
        return scope.childId("sqlDatabases", database, "containers", name);
    }

    // ── Throughput ───────────────────────────────────────────────────────────

    private Response databaseThroughput(Scope scope) {
        String database = scope.name(1);
        Optional<Map<String, Object>> found = dataPlane.database(scope.dataAccount(), database);
        if (found.isEmpty()) {
            return notFound(scope.id(), "sqlDatabases");
        }
        return throughputSettings(scope, ChildSettings.databaseKey(scope.dataAccount(), database),
                scope.childId("sqlDatabases", database), SQL_DATABASE_TYPE, found.get());
    }

    private Response containerThroughput(Scope scope) {
        String database = scope.name(1);
        String container = scope.name(2);
        Optional<Map<String, Object>> found = dataPlane.container(scope.dataAccount(), database, container);
        if (found.isEmpty()) {
            return notFound(scope.id(), "containers");
        }
        return throughputSettings(scope, ChildSettings.containerKey(scope.dataAccount(), database, container),
                containerId(scope, database, container), SQL_CONTAINER_TYPE, found.get());
    }

    /**
     * {@code GET|PUT .../throughputSettings/default}: what the resource's create options or a later update set.
     * {@code 404} when nothing set it, which is how Azure answers a resource that shares its database's throughput,
     * and {@code 400} on a serverless account, which has none to set.
     */
    private Response throughputSettings(Scope scope, String key, String parentId, String parentType,
                                        Map<String, Object> dataPlaneRecord) {
        if (scope.collection() || !THROUGHPUT_NAME.equalsIgnoreCase(scope.id().name())) {
            return notFound(scope.id(), THROUGHPUT);
        }
        if (serverless(scope.account())) {
            return badRequest("Reading or replacing offers is not supported for serverless accounts.");
        }
        Map<String, Object> stored = settings.of(key, dataPlaneRecord);
        return switch (scope.method()) {
            case "GET" -> stored.get("throughput") == null
                    ? notFound(scope.id(), THROUGHPUT)
                    : ok(throughputBody(parentId, parentType, ArmJson.cast(stored.get("throughput"))));
            case "PUT" -> {
                Map<String, Object> body = ArmJson.parseBodyStrict(scope.req());
                Map<String, Object> resource = ArmJson.cast(ArmJson.cast(body.get("properties")).get("resource"));
                Map<String, Object> throughput = throughputOf(resource)
                        .orElseThrow(() -> new Invalid("properties.resource names neither throughput nor "
                                + "autoscaleSettings."));
                Map<String, Object> updated = new LinkedHashMap<>(stored);
                updated.put("rid", dataPlaneRecord.get("_rid"));
                updated.put("throughput", throughput);
                settings.put(key, updated);
                yield accepted(scope.req(), scope.account(), parentId + "/" + THROUGHPUT + "/" + THROUGHPUT_NAME,
                        throughputBody(parentId, parentType, throughput));
            }
            default -> methodNotAllowed();
        };
    }

    /** The throughput a PUT's options set; else the one the resource had, when it is being replaced. */
    private static Optional<Map<String, Object>> withPrevious(Optional<Map<String, Object>> sent, Object previous) {
        if (sent.isPresent()) {
            return sent;
        }
        return previous instanceof Map<?, ?> map ? Optional.of(ArmJson.cast(map)) : Optional.empty();
    }

    /**
     * The options as sent, with the throughput they set as the integers {@link #throughputOf} read, since the spec
     * types {@code OptionsResource.throughput} as an integer and a string sent would otherwise read back as one. Only
     * those numbers change: anything else, in the options or beside {@code maxThroughput}, is kept as sent.
     */
    private static Map<String, Object> normalizedOptions(Map<String, Object> options,
                                                         Optional<Map<String, Object>> throughput) {
        Map<String, Object> normalized = new LinkedHashMap<>(options);
        throughput.ifPresent(sent -> {
            if (sent.containsKey("throughput")) {
                normalized.put("throughput", sent.get("throughput"));
            }
            Map<String, Object> autoscale = ArmJson.cast(sent.get("autoscaleSettings"));
            if (autoscale.containsKey("maxThroughput")) {
                Map<String, Object> settings = new LinkedHashMap<>(ArmJson.cast(options.get("autoscaleSettings")));
                settings.put("maxThroughput", autoscale.get("maxThroughput"));
                normalized.put("autoscaleSettings", settings);
            }
        });
        return normalized;
    }

    /** Manual {@code throughput} or {@code autoscaleSettings.maxThroughput}, as an options or a resource names them. */
    private static Optional<Map<String, Object>> throughputOf(Map<String, Object> source) {
        Map<String, Object> throughput = new LinkedHashMap<>();
        Integer manual = integer(source.get("throughput"));
        if (manual != null) {
            throughput.put("throughput", manual);
        }
        Integer max = integer(ArmJson.cast(source.get("autoscaleSettings")).get("maxThroughput"));
        if (manual != null && max != null) {
            throw new Invalid("Throughput is either manual or autoscale: send throughput or "
                    + "autoscaleSettings.maxThroughput, not both.");
        }
        if (max != null) {
            throughput.put("autoscaleSettings", Map.of("maxThroughput", max));
        }
        return throughput.isEmpty() ? Optional.empty() : Optional.of(throughput);
    }

    /**
     * A whole JSON number, or a string holding one: {@code az cosmosdb sql container create --throughput} sends the
     * string, and Azure reads it as the number. A fraction, a value past an int, or anything else is refused rather
     * than rounded.
     */
    private static Integer integer(Object value) {
        if (value == null) {
            return null;
        }
        try {
            return new BigDecimal(String.valueOf(value).trim()).intValueExact();
        } catch (NumberFormatException | ArithmeticException e) {
            throw new Invalid("The throughput '" + value + "' is not a whole number of RU/s.");
        }
    }

    private static Map<String, Object> throughputBody(String parentId, String parentType,
                                                      Map<String, Object> throughput) {
        Map<String, Object> resource = new LinkedHashMap<>(throughput);
        resource.put("minimumThroughput", MINIMUM_THROUGHPUT);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", parentId + "/" + THROUGHPUT + "/" + THROUGHPUT_NAME);
        body.put("name", THROUGHPUT_NAME);
        body.put("type", parentType + "/" + THROUGHPUT);
        body.put("properties", Map.of("resource", resource));
        return body;
    }

    // ── Child resources ──────────────────────────────────────────────────────

    /** The system properties of a data-plane record, which ARM answers in {@code properties.resource}. */
    private static void dataPlaneMetadata(Map<String, Object> record, Map<String, Object> resource) {
        for (String key : List.of("_rid", "_ts", "_etag", "_self")) {
            if (record.get(key) != null) {
                resource.put(key, record.get(key));
            }
        }
    }

    private static Map<String, Object> childBody(String id, String name, String type, Map<String, Object> resource,
                                                 Map<String, Object> settings) {
        Map<String, Object> options = settings == null ? Map.of() : ArmJson.cast(settings.get("options"));
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("resource", resource);
        properties.put("options", options);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", id);
        body.put("name", name);
        body.put("type", type);
        body.put("properties", properties);
        return body;
    }

    // ── Resource index, global names, reset ──────────────────────────────────

    @Override
    public boolean indexEnabled() {
        return config.services().cosmos().enabled();
    }

    /** The index entries of the accounts in {@code scope}; their databases and containers are deleted with them. */
    @Override
    public List<Map<String, Object>> indexEntries(ArmScope scope) {
        return accounts.list(scope).stream().map(ArmResourceStore.Stored::value)
                .map(account -> ArmResources.indexEntry(idOf(account), String.valueOf(account.get("name")),
                        ACCOUNT_TYPE, String.valueOf(account.get("location")), stringTags(account.get("tags"))))
                .toList();
    }

    /** Every stored account owns {@code {name}.documents.azure.com}. */
    @Override
    public List<Claim> globalNames() {
        return accounts.all().stream()
                .map(stored -> new Claim(CloudSuffix.COSMOS, stored.id().name(), stored.id()))
                .toList();
    }

    @Override
    public boolean holds(CloudSuffix suffix, String name, ArmResourceId owner) {
        return suffix == CloudSuffix.COSMOS
                && accounts.get(owner).filter(stored -> name.equalsIgnoreCase(stored.id().name())).isPresent();
    }

    /** Forgets every ARM resource: {@code POST /_floci/state/reset}. The data goes with the handler's own reset. */
    @Override
    public void clear() {
        accounts.clear();
        settings.clear();
        operations.clear();
    }

    // ── Request reading ──────────────────────────────────────────────────────

    /** The id of the account a request under {@code databaseAccounts/{a}} addresses. */
    private static ArmResourceId accountId(ArmResourceId id) {
        String name = id.names().isEmpty() ? "" : id.names().getFirst();
        return ArmResourceId.parse("/subscriptions/" + id.subscriptionId() + "/resourceGroups/" + id.resourceGroup()
                + "/providers/" + CosmosArmSurface.NAMESPACE + "/" + CosmosArmSurface.ACCOUNTS + "/" + name)
                .orElseThrow();
    }

    /** The canonical location of the PUT: the one the gate's location rule read, else the body's, else the default. */
    private String location(AzureRequest req, Map<String, Object> body) {
        if (req.armCall() != null && req.armCall().normalizedLocation() != null) {
            return req.armCall().normalizedLocation();
        }
        String sent = ArmJson.string(body, "location", null);
        return sent == null ? defaults.defaultLocation(req.scope()) : CloudCatalog.normalizeLocation(cloud(req), sent);
    }

    private static Map<String, Object> systemData(Map<String, Object> account) {
        Map<String, Object> systemData = new LinkedHashMap<>();
        systemData.put("createdAt", account.get("createdAt"));
        systemData.put("lastModifiedAt", account.get("lastModifiedAt"));
        return systemData;
    }

    private static Map<String, String> stringTags(Object tags) {
        Map<String, String> strings = new LinkedHashMap<>();
        ArmJson.cast(tags).forEach((key, value) -> strings.put(key, String.valueOf(value)));
        return strings;
    }

    private static Optional<ArmScope> scope(AzureRequest req) {
        if (req.scope() == null || req.scope().subscriptionId() == null) {
            return Optional.empty();
        }
        return Optional.of(new ArmScope(req.scope().subscriptionId(), req.scope().resourceGroup()));
    }

    private static CloudProfile cloud(AzureRequest req) {
        return req.scope() == null ? CloudCatalog.forNameOrPublic(CloudCatalog.PUBLIC_CLOUD) : req.scope().cloud();
    }

    private static String now() {
        return Instant.now().truncatedTo(ChronoUnit.MILLIS).toString();
    }

    private static List<String> segments(String tail) {
        List<String> segments = new ArrayList<>();
        for (String segment : tail.split("/")) {
            if (!segment.isEmpty()) {
                segments.add(segment);
            }
        }
        return segments;
    }

    private static String withoutQuery(String path) {
        int query = path.indexOf('?');
        return query < 0 ? path : path.substring(0, query);
    }

    // ── Refusals ─────────────────────────────────────────────────────────────

    /** A request body the contract refuses; answered as {@code 400 BadRequest}. */
    private static final class Invalid extends RuntimeException {
        Invalid(String message) {
            super(message, null, false, false);
        }
    }

    /** A write refused by a check that reads the stored account, thrown from inside a store change. */
    private static final class Refused extends RuntimeException {
        private final transient Response response;

        Refused(Response response) {
            super(null, null, false, false);
            this.response = response;
        }

        Response response() {
            return response;
        }
    }

    /** Refuses a PUT that moves an existing account: ARM fixes a resource's location at creation. */
    private static void refuseLocationChange(Map<String, Object> account, String location) {
        String stored = String.valueOf(account.get("location"));
        if (!stored.equalsIgnoreCase(location)) {
            throw new Refused(ArmErrors.error(400, "InvalidResourceLocation", "The resource '" + account.get("name")
                    + "' already exists in location '" + stored + "' in resource group '"
                    + ArmResourceId.parse(idOf(account)).map(ArmResourceId::resourceGroup).orElse("")
                    + "'. A resource with the same name cannot be created in location '" + location
                    + "'. Please select a new resource name."));
        }
    }

    // ── Responses ────────────────────────────────────────────────────────────

    private static Response ok(Object body) {
        return Response.ok(body).type("application/json").build();
    }

    private static Response notFound(ArmResourceId id, String type) {
        return ArmErrors.notFound("The Resource '" + CosmosArmSurface.NAMESPACE + "/" + type + "/" + id.name()
                + "' under resource group '" + id.resourceGroup()
                + "' was not found. For more details please go to https://aka.ms/ARMResourceNotFoundFix");
    }

    /**
     * A missing SQL database or container, as 2026 recordings answer one: not ARM's envelope but
     * {@code {"code": "NotFound", "message": ...}}, the data plane's NotFound wrapped twice and ending in
     * {@code resourceLink}. The ids and replica in it name nothing.
     */
    private static Response dataPlaneNotFound(String resourceLink) {
        String sdk = "RequestStats: , SDK: Microsoft.Azure.Documents.Common/2.14.0";
        String replica = "/apps/" + UUID.randomUUID() + "/services/" + UUID.randomUUID() + "/partitions/"
                + UUID.randomUUID() + "/replicas/" + (134_000_000_000_000_000L
                + ThreadLocalRandom.current().nextLong(1_000_000_000_000_000L)) + "s";
        String inner = "Message: {\\\"Errors\\\":[\\\"Resource Not Found. Learn more:"
                + " https://aka.ms/cosmosdb-tsg-not-found\\\"]}\\r\\nActivityId: " + UUID.randomUUID()
                + ", Request URI: " + replica + ", " + sdk;
        return unwrappedNotFound("Message: {\"code\":\"NotFound\",\"message\":\"" + inner + "\"}, Request URI: "
                + resourceLink + ", " + sdk);
    }

    /**
     * A missing SQL role definition or assignment ({@code kind}), as a 2025 recording answers one:
     * {@code {"code": "NotFound", "message": "Unable to find a SQL Role ... with ID [{id}]. ..."}}.
     */
    private static Response roleNotFound(String kind, String id) {
        return unwrappedNotFound("Unable to find a SQL Role " + kind + " with ID [" + id + "].\r\nActivityId: "
                + UUID.randomUUID() + ", Microsoft.Azure.Documents.Common/2.14.0");
    }

    private static Response unwrappedNotFound(String message) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("code", "NotFound");
        body.put("message", message);
        return Response.status(404).entity(body).type("application/json").build();
    }

    private static Response parentNotFound(ArmResourceId id, ArmResourceId parentId) {
        return ArmErrors.error(404, "ParentResourceNotFound", "Failed to perform the operation on resource(s) of"
                + " type '" + id.typePath() + "', because the parent resource '" + parentId.id()
                + "' could not be found.");
    }

    private static Response unknownPath(List<String> tail) {
        return ArmErrors.notFound("Unknown Microsoft.DocumentDB path: " + String.join("/", tail));
    }

    private static Response badRequest(String message) {
        return ArmErrors.error(400, "BadRequest", message);
    }

    private static Response methodNotAllowed() {
        return Response.status(405).build();
    }
}
