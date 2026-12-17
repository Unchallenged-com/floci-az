package io.floci.az.services.appconfig;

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
import io.floci.az.core.arm.GlobalNameRegistry;
import io.floci.az.core.arm.GlobalNameSource;
import io.floci.az.core.arm.StoreIndexSource;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.cloud.CloudDefaults;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.cloud.CloudSuffix;
import io.floci.core.lifecycle.Resettable;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The {@code Microsoft.AppConfiguration} management plane: configuration stores and their access keys.
 *
 * <pre>
 *   PUT/GET/PATCH/DELETE .../configurationStores/{store}      GET .../configurationStores (resource group or subscription)
 *   POST                 .../configurationStores/{store}/listKeys | regenerateKey
 *   GET                  /subscriptions/{sub}/providers/Microsoft.AppConfiguration/deletedConfigurationStores
 *   GET                  .../locations/{location}/deletedConfigurationStores/{store}
 *   POST                 .../locations/{location}/deletedConfigurationStores/{store}/purge
 *   POST                 .../checkNameAvailability, .../locations/{location}/checkNameAvailability
 *   GET                  .../locations/{location}/operationsStatus/{id} | operationResults/{id} (a delete's)
 * </pre>
 *
 * <p>How floci-az departs from Azure:
 * <ul>
 *   <li>Every write is long-running in Azure. floci-az finishes it before answering, so the body already reads
 *       {@code Succeeded} and no polling header is sent, except for a delete, which answers as Azure does:
 *       {@code 202} with an operation to poll, which has already succeeded.</li>
 *   <li>A store is the data-plane account of its name lowercase, served at {@code /{store}-appconfig}, which its
 *       {@code endpoint} answers.</li>
 *   <li>The format of an access key's value is the emulator's: 256 random bits, base64. Its id is 16 hexadecimal
 *       digits, as the REST spec's examples show, and stays when the key is regenerated.</li>
 * </ul>
 *
 * <p>The keys are those Learn's "Access Azure App Configuration using access keys" describes: two read-write and two
 * read-only, deleted when local authentication is disabled ({@code listKeys} then answers none) and generated anew when
 * it is enabled again.
 *
 * <p>Deleting a Standard or Premium store soft-deletes it, as Learn's "Soft delete in Azure App Configuration" says:
 * a record in a second store, which {@code ConfigurationStores_ListDeleted}, {@code _GetDeleted} and
 * {@code _PurgeDeleted} serve, keeps the store and its key-values (moved out of the data plane's reach) until it is
 * recovered ({@code createMode: Recover}), purged, or its {@code scheduledPurgeDate} passes. "To recreate an App
 * Configuration store with the same name as a deleted store, you must purge the deleted store first", so a deleted
 * store holds its name: the records are read on each create rather than claimed in the name registry, so no hold
 * outlives its record. Free and Developer stores are deleted outright: "Soft delete isn't available in the Free and
 * Developer tiers."
 */
@ApplicationScoped
public class AppConfigArmService implements StoreIndexSource, GlobalNameSource, Resettable {

    private static final Logger LOG = Logger.getLogger(AppConfigArmService.class);

    static final String STORE = "appconfig-arm";
    private static final String TYPE = AppConfigArmSurface.NAMESPACE + "/" + AppConfigArmSurface.STORES;
    /** The four keys of a store, in the order {@code listKeys} answers them, and whether each is read-only. */
    private static final List<Map.Entry<String, Boolean>> KEY_NAMES = List.of(
            Map.entry("Primary", false), Map.entry("Secondary", false),
            Map.entry("Primary Read Only", true), Map.entry("Secondary Read Only", true));
    private static final int KEY_BYTES = 32;
    private static final int KEY_ID_BYTES = 8;
    /** A retention Azure applies when the PUT names none: the REST spec's default and Azure CLI's recorded answer. */
    private static final int DEFAULT_SOFT_DELETE_DAYS = 7;
    private static final long DEFAULT_REVISION_RETENTION_SECONDS = 2592000L;

    /** A deleted store's id type, which {@link #deletedStores} is keyed by. */
    private static final String DELETED_ID_TYPE =
            AppConfigArmSurface.NAMESPACE + "/locations/deletedConfigurationStores";
    /** The {@code type} a deleted store answers with: without the location, as Azure CLI's recording shows. */
    private static final String DELETED_TYPE = AppConfigArmSurface.NAMESPACE + "/deletedConfigurationStores";
    private static final String DELETED_STORES = "deletedConfigurationStores";
    /** Where a deleted store's record keeps the store it replaced, for a recover. Never returned to a client. */
    private static final String ORIGINAL_STORE = "store";
    /** The tiers without soft delete. */
    private static final Set<String> TIERS_WITHOUT_SOFT_DELETE = Set.of("free", "developer");
    /** How a deleted store's dates read in Azure CLI's recording: whole seconds, {@code +00:00}. */
    private static final DateTimeFormatter DELETED_DATE =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ssxxx").withZone(ZoneOffset.UTC);

    private static final String OPERATIONS_STATUS = "operationsStatus";
    private static final String OPERATION_RESULTS = "operationResults";
    /**
     * What an operation's URL token starts with: the resource type, base64url, then a dot, as every token in Azure
     * CLI's and PowerShell's recordings does ({@code Y29uZmlndXJhdGlvblN0b3Jlcw.}). The status names the operation
     * by what follows the dot.
     */
    private static final String OPERATION_PREFIX = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(AppConfigArmSurface.STORES.getBytes(StandardCharsets.UTF_8)) + ".";
    private static final int OPERATION_BYTES = 32;
    /** Deletes kept for polling; older ones are answered 404, as an operation that was never handed out is. */
    private static final int MAX_TRACKED_OPERATIONS = 1000;

    private final EmulatorConfig config;
    private final CloudDefaults defaults;
    private final AppConfigHandler dataPlane;
    private final GlobalNameRegistry names;
    private final ArmResourceStore<Map<String, Object>> stores;
    private final ArmResourceStore<Map<String, Object>> deletedStores;
    private final SecureRandom random = new SecureRandom();
    /** The deletes handed out for polling, by their URL token, each done before its {@code 202}. */
    private final Map<String, CompletedOperation> operations = new LinkedHashMap<>();

    /** A delete that has finished, under the subscription and location its URLs name. */
    private record CompletedOperation(String subscriptionId, String location) {
    }

    @Inject
    public AppConfigArmService(EmulatorConfig config, StorageFactory storageFactory, CloudDefaults defaults,
                               AppConfigHandler dataPlane, GlobalNameRegistry names) {
        this.config = config;
        this.defaults = defaults;
        this.dataPlane = dataPlane;
        this.names = names;
        this.stores = ArmResourceStore.create(storageFactory, STORE, TYPE, documentType(),
                AppConfigArmService::idOf, key -> false);
        this.deletedStores = ArmResourceStore.create(storageFactory, STORE, DELETED_ID_TYPE, documentType(),
                AppConfigArmService::idOf, key -> false);
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private static Class<Map<String, Object>> documentType() {
        return (Class) Map.class;
    }

    private static String idOf(Map<String, Object> store) {
        return String.valueOf(store.get("id"));
    }

    /** The data-plane account of a store: its name lowercase, as the store's host name is. */
    static String dataPlaneAccount(String storeName) {
        return storeName.toLowerCase(Locale.ROOT);
    }

    /** Serves one request under {@code /providers/Microsoft.AppConfiguration/}. */
    public synchronized Response handle(AzureRequest req) {
        try {
            return route(req);
        } catch (ArmJson.InvalidBodyException e) {
            return ArmErrors.error(400, "BadRequest", "The request content was invalid and could not be deserialized.");
        }
    }

    private Response route(AzureRequest req) {
        String resource = withoutQuery(req.resourcePath());
        String path = resource.startsWith("/") ? resource : "/" + resource;
        String method = req.method().toUpperCase(Locale.ROOT);
        List<String> tail = segments(ArmPaths.afterProvider(path, AppConfigArmSurface.NAMESPACE, ""));
        Optional<Response> subscriptionLevel = subscriptionPath(req, method, tail);
        if (subscriptionLevel.isPresent()) {
            return subscriptionLevel.get();
        }
        if (tail.isEmpty() || !tail.getFirst().equalsIgnoreCase(AppConfigArmSurface.STORES) || tail.size() > 3) {
            return unknownPath(tail);
        }
        String action = null;
        String resourcePath = path;
        if (tail.size() == 3) {
            action = tail.getLast().toLowerCase(Locale.ROOT);
            resourcePath = path.substring(0, path.length() - tail.getLast().length() - 1);
            if (!action.equals("listkeys") && !action.equals("regeneratekey")) {
                return unknownPath(tail);
            }
        }
        Optional<ArmResourceId> parsed = ArmResourceId.parse(resourcePath);
        if (parsed.isEmpty() || parsed.get().subscriptionId() == null) {
            return unknownPath(tail);
        }
        ArmResourceId id = parsed.get();
        if (id.isCollection()) {
            return "GET".equals(method) ? listStores(req) : methodNotAllowed();
        }
        if (id.resourceGroup() == null) {
            return unknownPath(tail);
        }
        if (action != null) {
            if (!"POST".equals(method)) {
                return methodNotAllowed();
            }
            return action.equals("listkeys") ? listKeys(req, id) : regenerateKey(req, id);
        }
        return switch (method) {
            case "PUT" -> putStore(req, id);
            case "GET" -> stores.get(id).map(stored -> ok(storeBody(req, stored.value()))).orElseGet(() -> notFound(id));
            case "PATCH" -> patchStore(req, id);
            case "DELETE" -> deleteStore(req, id);
            default -> methodNotAllowed();
        };
    }

    // ── Stores ───────────────────────────────────────────────────────────────

    /** {@code ConfigurationStores_Create}: {@code 201} for a new store, {@code 200} for an existing one. */
    private Response putStore(AzureRequest req, ArmResourceId id) {
        Map<String, Object> body = ArmJson.parseBodyStrict(req);
        String location = location(req, body);
        Map<String, Object> sentProperties = ArmJson.cast(body.get("properties"));
        if (stores.get(id).isEmpty()) {
            List<ArmResourceStore.Stored<Map<String, Object>>> named = deletedStoresNamed(id.name());
            Optional<ArmResourceStore.Stored<Map<String, Object>>> own = named.stream()
                    .filter(deleted -> originalId(deleted.value()).equals(id.canonicalKey())).findFirst();
            if (own.isPresent() && "recover".equalsIgnoreCase(String.valueOf(sentProperties.get("createMode")))) {
                return recoverStore(req, id, own.get(), body);
            }
            if (!named.isEmpty()) {
                return ArmErrors.error(409, "Conflict", AppConfigArmSurface.NAME_TAKEN);
            }
        }
        ArmResourceStore.Written<Map<String, Object>> written = stores.createOrUpdate(id, existing -> {
            Map<String, Object> store = new LinkedHashMap<>();
            store.put("id", existing.map(AppConfigArmService::idOf).orElse(provisionedId(id)));
            store.put("name", existing.map(stored -> stored.get("name")).orElse(id.name()));
            store.put("location", location);
            store.put("sku", sku(body.get("sku")));
            store.put("tags", new LinkedHashMap<>(ArmJson.cast(body.get("tags"))));
            Map<String, Object> properties = new LinkedHashMap<>();
            properties.put("disableLocalAuth", Boolean.TRUE.equals(sentProperties.get("disableLocalAuth")));
            properties.put("softDeleteRetentionInDays",
                    sentProperties.getOrDefault("softDeleteRetentionInDays", DEFAULT_SOFT_DELETE_DAYS));
            properties.put("enablePurgeProtection", Boolean.TRUE.equals(sentProperties.get("enablePurgeProtection")));
            properties.put("defaultKeyValueRevisionRetentionPeriodInSeconds", sentProperties.getOrDefault(
                    "defaultKeyValueRevisionRetentionPeriodInSeconds", DEFAULT_REVISION_RETENTION_SECONDS));
            if (sentProperties.get("publicNetworkAccess") != null) {
                properties.put("publicNetworkAccess", sentProperties.get("publicNetworkAccess"));
            }
            store.put("properties", properties);
            String now = now();
            store.put("creationDate", existing.map(stored -> stored.get("creationDate")).orElse(now));
            store.put("lastModifiedAt", now);
            store.put("keys", keysFor(Boolean.TRUE.equals(properties.get("disableLocalAuth")),
                    existing.map(stored -> stored.get("keys")).orElse(null)));
            return store;
        });
        LOG.infov("ARM: {0} App Configuration store {1}", written.created() ? "created" : "updated", id.id());
        Map<String, Object> answer = storeBody(req, written.stored().value());
        if (written.created()) {
            answer.put("id", id.id());
        }
        return Response.status(written.created() ? 201 : 200).entity(answer).type("application/json").build();
    }

    /** {@code ConfigurationStores_Update}: tags and sku replace the store's; properties merge key by key. */
    private Response patchStore(AzureRequest req, ArmResourceId id) {
        Map<String, Object> body = ArmJson.parseBodyStrict(req);
        return stores.update(id, store -> {
                    Map<String, Object> updated = new LinkedHashMap<>(store);
                    if (body.containsKey("tags")) {
                        updated.put("tags", new LinkedHashMap<>(ArmJson.cast(body.get("tags"))));
                    }
                    if (body.get("sku") instanceof Map<?, ?>) {
                        updated.put("sku", sku(body.get("sku")));
                    }
                    Map<String, Object> properties = new LinkedHashMap<>(ArmJson.cast(store.get("properties")));
                    ArmJson.cast(body.get("properties")).forEach((name, value) -> {
                        if (value != null) {
                            properties.put(name, value);
                        }
                    });
                    updated.put("properties", properties);
                    updated.put("keys", keysFor(Boolean.TRUE.equals(properties.get("disableLocalAuth")),
                            store.get("keys")));
                    updated.put("lastModifiedAt", now());
                    return updated;
                })
                .map(stored -> ok(storeBody(req, stored.value())))
                .orElseGet(() -> notFound(id));
    }

    /**
     * {@code ConfigurationStores_Delete}: {@code 202} with an operation to poll, {@code 204} for no store. A Standard
     * or Premium store is soft-deleted, its key-values set aside; a Free or Developer one goes with its key-values.
     */
    private Response deleteStore(AzureRequest req, ArmResourceId id) {
        Optional<ArmResourceStore.Stored<Map<String, Object>>> deleted = stores.delete(id);
        if (deleted.isEmpty()) {
            return Response.noContent().build();
        }
        Map<String, Object> store = deleted.get().value();
        String account = dataPlaneAccount(String.valueOf(store.get("name")));
        String tier = String.valueOf(ArmJson.cast(store.get("sku")).get("name")).toLowerCase(Locale.ROOT);
        if (TIERS_WITHOUT_SOFT_DELETE.contains(tier)) {
            dataPlane.dropAccount(account);
            LOG.infov("ARM: deleted App Configuration store {0}", id.id());
        } else {
            softDelete(req, deleted.get());
            dataPlane.setAccountAside(account);
            LOG.infov("ARM: soft-deleted App Configuration store {0}", id.id());
        }
        return acceptedDelete(req, id.subscriptionId(), String.valueOf(store.get("location")));
    }

    /**
     * The {@code 202} Azure answers a store delete with, in Azure CLI's (2026, 2025-08-01-preview) and PowerShell's
     * (2026, 2024-06-01) recordings: no body, {@code Azure-AsyncOperation} under
     * {@code locations/{location}/operationsStatus/} and {@code Location} under {@code .../operationResults/}, both
     * with the request's api-version. The later recording sends no {@code Retry-After}, so none is sent. The URLs are
     * built from the caller's own scheme and host: a client that reached us over TLS refuses to send credentials to a
     * downgraded http:// poll URL.
     */
    private Response acceptedDelete(AzureRequest req, String sub, String location) {
        byte[] bytes = new byte[OPERATION_BYTES];
        random.nextBytes(bytes);
        String token = OPERATION_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        String normalizedLocation = CloudCatalog.normalizeLocation(cloud(req), location);
        operations.put(token, new CompletedOperation(sub, normalizedLocation));
        if (operations.size() > MAX_TRACKED_OPERATIONS) {
            operations.remove(operations.keySet().iterator().next());
        }
        return Response.status(202)
                .header("Azure-AsyncOperation", operationUrl(req, sub, normalizedLocation, OPERATIONS_STATUS, token))
                .header("Location", operationUrl(req, sub, normalizedLocation, OPERATION_RESULTS, token))
                .build();
    }

    /**
     * A delete's status or result, as the recordings answer a finished one: the status {@code Succeeded} with the
     * operation's id and name and a null {@code error}, the same {@code Azure-AsyncOperation} header again; the result
     * {@code 200} with no body. A token no delete handed out under this subscription and location is not found, an
     * emulator choice: Azure's answer to one is not recorded.
     */
    private Response operation(AzureRequest req, String sub, String location, String token, boolean status) {
        CompletedOperation done = operations.get(token);
        String normalizedLocation = CloudCatalog.normalizeLocation(cloud(req), location);
        if (done == null || !done.subscriptionId().equalsIgnoreCase(sub)
                || !done.location().equalsIgnoreCase(normalizedLocation)) {
            return ArmErrors.notFound("The operation '" + token + "' was not found.");
        }
        if (!status) {
            return Response.ok().build();
        }
        String name = token.substring(OPERATION_PREFIX.length());
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", "/subscriptions/" + sub + "/providers/" + AppConfigArmSurface.NAMESPACE + "/locations/"
                + normalizedLocation + "/" + OPERATIONS_STATUS + "/" + name);
        body.put("name", name);
        body.put("status", "Succeeded");
        body.put("error", null);
        return Response.ok(body).type("application/json")
                .header("Azure-AsyncOperation", operationUrl(req, sub, normalizedLocation, OPERATIONS_STATUS, token))
                .build();
    }

    private String operationUrl(AzureRequest req, String sub, String location, String kind, String token) {
        String apiVersion = req.queryParams() == null ? null : req.queryParams().get("api-version");
        String query = apiVersion == null || apiVersion.isBlank()
                ? "" : "?api-version=" + URLEncoder.encode(apiVersion, StandardCharsets.UTF_8);
        return RequestUrls.resolveBaseUrl(req, config) + "/subscriptions/" + sub + "/providers/"
                + AppConfigArmSurface.NAMESPACE + "/locations/" + location + "/" + kind + "/" + token + query;
    }

    /**
     * {@code createMode: Recover} of the store's own deleted record: the store comes back as it was deleted, with its
     * keys and key-values, and only the request's tags, as Azure CLI's recorded {@code az appconfig recover} shows
     * (its creation date kept, the tags it had replaced by the none the request sends). {@code 201}, as recorded.
     */
    private Response recoverStore(AzureRequest req, ArmResourceId id, ArmResourceStore.Stored<Map<String, Object>> own,
                                  Map<String, Object> body) {
        Map<String, Object> recovered = new LinkedHashMap<>(ArmJson.cast(own.value().get(ORIGINAL_STORE)));
        recovered.put("tags", new LinkedHashMap<>(ArmJson.cast(body.get("tags"))));
        recovered.put("lastModifiedAt", now());
        Map<String, Object> store = stores.createOrUpdate(id, existing -> recovered).stored().value();
        deletedStores.delete(own.id());
        dataPlane.restoreAccount(dataPlaneAccount(String.valueOf(store.get("name"))));
        LOG.infov("ARM: recovered App Configuration store {0}", id.id());
        Map<String, Object> answer = storeBody(req, store);
        answer.put("id", id.id());
        return Response.status(201).entity(answer).type("application/json").build();
    }

    // ── Deleted stores ───────────────────────────────────────────────────────

    /**
     * The paths under the subscription: the deleted stores and the name checks. Empty for any other, which the
     * resource paths then answer.
     */
    private Optional<Response> subscriptionPath(AzureRequest req, String method, List<String> tail) {
        String sub = req.scope() == null ? null : req.scope().subscriptionId();
        if (sub == null || tail.isEmpty()) {
            return Optional.empty();
        }
        int size = tail.size();
        boolean located = size >= 3 && tail.getFirst().equalsIgnoreCase("locations");
        if (size == 1 && tail.getFirst().equalsIgnoreCase(DELETED_STORES)) {
            return Optional.of("GET".equals(method) ? listDeletedStores(sub) : methodNotAllowed());
        }
        if ((size == 1 || size == 3 && located) && tail.getLast().equalsIgnoreCase("checkNameAvailability")) {
            return Optional.of("POST".equals(method) ? checkNameAvailability(req) : methodNotAllowed());
        }
        if (located && size == 4 && (tail.get(2).equalsIgnoreCase(OPERATIONS_STATUS)
                || tail.get(2).equalsIgnoreCase(OPERATION_RESULTS))) {
            boolean status = tail.get(2).equalsIgnoreCase(OPERATIONS_STATUS);
            return Optional.of("GET".equals(method)
                    ? operation(req, sub, tail.get(1), tail.get(3), status) : methodNotAllowed());
        }
        if (located && tail.get(2).equalsIgnoreCase(DELETED_STORES)
                && (size == 4 || size == 5 && tail.getLast().equalsIgnoreCase("purge"))) {
            ArmResourceId id = deletedStoreId(req, sub, tail.get(1), tail.get(3));
            if (size == 5) {
                return Optional.of("POST".equals(method) ? purgeDeletedStore(id) : methodNotAllowed());
            }
            return Optional.of("GET".equals(method) ? getDeletedStore(id) : methodNotAllowed());
        }
        return Optional.empty();
    }

    /** Records a store just deleted, with the {@code DeletedConfigurationStoreProperties} the spec and the CLI show. */
    private void softDelete(AzureRequest req, ArmResourceStore.Stored<Map<String, Object>> deleted) {
        Map<String, Object> store = deleted.value();
        Map<String, Object> settings = ArmJson.cast(store.get("properties"));
        int retentionDays = settings.get("softDeleteRetentionInDays") instanceof Number days
                ? days.intValue() : DEFAULT_SOFT_DELETE_DAYS;
        Instant deletedAt = Instant.now().truncatedTo(ChronoUnit.SECONDS);
        String location = String.valueOf(store.get("location"));
        String name = String.valueOf(store.get("name"));

        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("configurationStoreId", idOf(store));
        properties.put("location", location);
        properties.put("deletionDate", DELETED_DATE.format(deletedAt));
        properties.put("scheduledPurgeDate", DELETED_DATE.format(deletedAt.plus(retentionDays, ChronoUnit.DAYS)));
        properties.put("tags", new LinkedHashMap<>(ArmJson.cast(store.get("tags"))));
        properties.put("purgeProtectionEnabled", Boolean.TRUE.equals(settings.get("enablePurgeProtection")));

        Map<String, Object> record = new LinkedHashMap<>();
        record.put("id", deletedStoreId(req, deleted.id().subscriptionId(), location, name.toLowerCase(Locale.ROOT))
                .id());
        record.put("name", name);
        record.put("type", DELETED_TYPE);
        record.put("properties", properties);
        record.put(ORIGINAL_STORE, store);
        deletedStores.put(record);
    }

    /** {@code ConfigurationStores_ListDeleted}: one page holds them all, so there is no {@code nextLink}. */
    private Response listDeletedStores(String sub) {
        dropExpiredDeletedStores();
        return ok(Map.of("value", deletedStores.list(new ArmScope(sub, null)).stream()
                .map(stored -> deletedStoreBody(stored.value())).toList()));
    }

    /** {@code ConfigurationStores_GetDeleted}. */
    private Response getDeletedStore(ArmResourceId id) {
        dropExpiredDeletedStores();
        return deletedStores.get(id).map(stored -> ok(deletedStoreBody(stored.value())))
                .orElseGet(() -> deletedStoreNotFound(id));
    }

    /**
     * {@code ConfigurationStores_PurgeDeleted}: {@code 200} with no body once the store and its key-values are gone,
     * as the .NET SDK's and Azure CLI's recordings show. Learn says a store with purge protection "can't be purged
     * during the retention period", but no public source gives the refusal's code: ARM's generic {@code Conflict}
     * stands in, as for Key Vault.
     */
    private Response purgeDeletedStore(ArmResourceId id) {
        dropExpiredDeletedStores();
        Optional<ArmResourceStore.Stored<Map<String, Object>>> found = deletedStores.get(id);
        if (found.isEmpty()) {
            return deletedStoreNotFound(id);
        }
        if (Boolean.TRUE.equals(ArmJson.cast(found.get().value().get("properties")).get("purgeProtectionEnabled"))) {
            return ArmErrors.error(409, "Conflict", "The configuration store '" + id.name()
                    + "' has purge protection enabled: it cannot be purged during its retention period.");
        }
        deletedStores.delete(id);
        dataPlane.dropSetAsideAccount(dataPlaneAccount(String.valueOf(found.get().value().get("name"))));
        LOG.infov("ARM: purged deleted App Configuration store {0}", id.name());
        return Response.ok().build();
    }

    /**
     * {@code Operations_CheckNameAvailability} and {@code Operations_RegionalCheckNameAvailability}: taken while a
     * store or a deleted store holds the name, in the words of the spec's examples and of PowerShell's recording.
     */
    private Response checkNameAvailability(AzureRequest req) {
        String name = ArmJson.string(ArmJson.parseBodyLenient(req), "name", "");
        boolean taken = names.owner(cloud(req), CloudSuffix.APPCONFIG, name).isPresent()
                || !deletedStoresNamed(name).isEmpty();
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("nameAvailable", !taken);
        answer.put("message", taken ? AppConfigArmSurface.NAME_TAKEN : "The specified name is available.");
        answer.put("reason", taken ? "AlreadyExists" : null);
        return ok(answer);
    }

    /** The deleted stores of this name in every subscription: the name is global, as a live store's is. */
    private List<ArmResourceStore.Stored<Map<String, Object>>> deletedStoresNamed(String name) {
        dropExpiredDeletedStores();
        return deletedStores.all().stream().filter(stored -> name.equalsIgnoreCase(stored.id().name())).toList();
    }

    /** Records past their purge date go, with their key-values, the next time anything reads the deleted stores. */
    private void dropExpiredDeletedStores() {
        Instant now = Instant.now();
        for (ArmResourceStore.Stored<Map<String, Object>> expired : deletedStores.deleteIf(record ->
                OffsetDateTime.parse(String.valueOf(ArmJson.cast(record.get("properties")).get("scheduledPurgeDate")))
                        .toInstant().isBefore(now))) {
            dataPlane.dropSetAsideAccount(dataPlaneAccount(String.valueOf(expired.value().get("name"))));
        }
    }

    /**
     * A store's id as Azure answers it once the store is provisioned: its name lowercase, its {@code name} as created,
     * as Azure CLI's recorded reads show. The {@code 201} of a create, and of a recover, still answers the id the
     * request named, as recorded.
     */
    private static String provisionedId(ArmResourceId id) {
        return id.id().substring(0, id.id().length() - id.name().length()) + id.name().toLowerCase(Locale.ROOT);
    }

    private static String originalId(Map<String, Object> record) {
        String id = String.valueOf(ArmJson.cast(record.get("properties")).get("configurationStoreId"));
        return ArmResourceId.parse(id).map(ArmResourceId::canonicalKey).orElse(id);
    }

    private ArmResourceId deletedStoreId(AzureRequest req, String sub, String location, String name) {
        return ArmResourceId.parse("/subscriptions/" + sub + "/providers/" + AppConfigArmSurface.NAMESPACE
                + "/locations/" + CloudCatalog.normalizeLocation(cloud(req), location) + "/" + DELETED_STORES + "/"
                + name).orElseThrow();
    }

    private static Map<String, Object> deletedStoreBody(Map<String, Object> record) {
        Map<String, Object> body = new LinkedHashMap<>(record);
        body.remove(ORIGINAL_STORE);
        return body;
    }

    /** A deleted store that is not there, as the .NET SDK's recording answers one just purged. */
    private static Response deletedStoreNotFound(ArmResourceId id) {
        return ArmErrors.error(404, "EntityNotFound", "The resource with id '" + id.name() + "' was not found.");
    }

    private Response listStores(AzureRequest req) {
        if (req.scope() == null || req.scope().subscriptionId() == null) {
            return ok(Map.of("value", List.of()));
        }
        ArmScope scope = new ArmScope(req.scope().subscriptionId(), req.scope().resourceGroup());
        return ok(Map.of("value", stores.list(scope).stream().map(stored -> storeBody(req, stored.value())).toList()));
    }

    // ── Keys ─────────────────────────────────────────────────────────────────

    /** {@code ConfigurationStores_ListKeys}: the four keys, or none when local authentication is disabled. */
    private Response listKeys(AzureRequest req, ArmResourceId id) {
        return stores.get(id)
                .map(stored -> {
                    String endpoint = endpoint(req, stored.value());
                    List<Map<String, Object>> keys = keys(stored.value()).stream()
                            .map(key -> apiKey(key, endpoint)).toList();
                    Map<String, Object> page = new LinkedHashMap<>();
                    page.put("value", keys);
                    page.put("nextLink", null);
                    return ok(page);
                })
                .orElseGet(() -> notFound(id));
    }

    /** {@code ConfigurationStores_RegenerateKey}: a new value for the key {@code id} names, answered as it is now. */
    private Response regenerateKey(AzureRequest req, ArmResourceId id) {
        Object keyId = ArmJson.parseBodyStrict(req).get("id");
        Optional<ArmResourceStore.Stored<Map<String, Object>>> found = stores.get(id);
        if (found.isEmpty()) {
            return notFound(id);
        }
        boolean known = keys(found.get().value()).stream().anyMatch(key -> key.get("id").equals(keyId));
        if (!known) {
            return ArmErrors.error(400, "BadRequest", "The store has no access key with id '" + keyId + "'.");
        }
        Map<String, Object> store = stores.update(id, current -> {
            Map<String, Object> updated = new LinkedHashMap<>(current);
            List<Map<String, Object>> keys = new ArrayList<>();
            for (Map<String, Object> key : keys(current)) {
                Map<String, Object> copy = new LinkedHashMap<>(key);
                if (copy.get("id").equals(keyId)) {
                    copy.put("value", randomKey());
                    copy.put("lastModified", now());
                }
                keys.add(copy);
            }
            updated.put("keys", keys);
            return updated;
        }).orElseThrow().value();
        String endpoint = endpoint(req, store);
        return keys(store).stream().filter(key -> key.get("id").equals(keyId)).findFirst()
                .map(key -> ok(apiKey(key, endpoint))).orElseGet(() -> notFound(id));
    }

    /**
     * The keys a store keeps: none while local authentication is disabled, the ones it has otherwise, or four new
     * ones when it has none.
     */
    private List<Map<String, Object>> keysFor(boolean localAuthDisabled, Object existing) {
        if (localAuthDisabled) {
            return List.of();
        }
        List<Map<String, Object>> current = existing == null ? List.of() : castList(existing);
        if (!current.isEmpty()) {
            return current;
        }
        String now = now();
        List<Map<String, Object>> keys = new ArrayList<>();
        for (Map.Entry<String, Boolean> name : KEY_NAMES) {
            Map<String, Object> key = new LinkedHashMap<>();
            byte[] idBytes = new byte[KEY_ID_BYTES];
            random.nextBytes(idBytes);
            key.put("id", HexFormat.of().withUpperCase().formatHex(idBytes));
            key.put("name", name.getKey());
            key.put("value", randomKey());
            key.put("lastModified", now);
            key.put("readOnly", name.getValue());
            keys.add(key);
        }
        return keys;
    }

    static List<Map<String, Object>> keys(Map<String, Object> store) {
        Object keys = store.get("keys");
        return keys == null ? List.of() : castList(keys);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> castList(Object value) {
        return value instanceof List<?> list ? (List<Map<String, Object>>) list : List.of();
    }

    private static Map<String, Object> apiKey(Map<String, Object> key, String endpoint) {
        Map<String, Object> apiKey = new LinkedHashMap<>();
        apiKey.put("id", key.get("id"));
        apiKey.put("name", key.get("name"));
        apiKey.put("value", key.get("value"));
        apiKey.put("connectionString", "Endpoint=" + endpoint + ";Id=" + key.get("id") + ";Secret=" + key.get("value"));
        apiKey.put("lastModified", key.get("lastModified"));
        apiKey.put("readOnly", key.get("readOnly"));
        return apiKey;
    }

    private String randomKey() {
        byte[] bytes = new byte[KEY_BYTES];
        random.nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    // ── Bodies ───────────────────────────────────────────────────────────────

    private Map<String, Object> storeBody(AzureRequest req, Map<String, Object> store) {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("provisioningState", "Succeeded");
        properties.put("creationDate", store.get("creationDate"));
        properties.put("endpoint", endpoint(req, store));
        properties.putAll(ArmJson.cast(store.get("properties")));
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", TYPE);
        body.put("location", store.get("location"));
        body.put("properties", properties);
        body.put("sku", store.get("sku"));
        Map<String, Object> systemData = new LinkedHashMap<>();
        systemData.put("createdAt", store.get("creationDate"));
        systemData.put("lastModifiedAt", store.get("lastModifiedAt"));
        body.put("systemData", systemData);
        body.put("id", idOf(store));
        body.put("name", store.get("name"));
        body.put("tags", store.get("tags"));
        return body;
    }

    /** The store's data-plane endpoint as the caller of {@code req} reaches floci-az. */
    private static String endpoint(AzureRequest req, Map<String, Object> store) {
        String authority = RequestUrls.resolveAuthority(req);
        if (authority == null || authority.isBlank()) {
            authority = "localhost:4577";
        }
        String scheme = req.headers() == null ? null : req.headers().getHeaderString("X-Forwarded-Proto");
        if (scheme == null || scheme.isBlank()) {
            scheme = req.secure() ? "https" : "http";
        }
        return scheme + "://" + authority + "/" + dataPlaneAccount(String.valueOf(store.get("name"))) + "-appconfig";
    }

    /** The sku as Azure answers it: the name lowercase, as Azure CLI's recorded {@code GET} reads it back. */
    private static Map<String, Object> sku(Object sent) {
        Object name = ArmJson.cast(sent).get("name");
        return Map.of("name", name == null ? "free" : name.toString().toLowerCase(Locale.ROOT));
    }

    // ── Resource index, reset ────────────────────────────────────────────────

    @Override
    public boolean indexEnabled() {
        return config.services().appConfig().enabled();
    }

    @Override
    public List<Map<String, Object>> indexEntries(ArmScope scope) {
        return stores.list(scope).stream().map(ArmResourceStore.Stored::value)
                .map(store -> ArmResources.indexEntry(idOf(store), String.valueOf(store.get("name")), TYPE,
                        String.valueOf(store.get("location")), stringTags(store.get("tags"))))
                .toList();
    }

    @Override
    public List<Claim> globalNames() {
        return stores.all().stream()
                .map(stored -> new Claim(CloudSuffix.APPCONFIG, String.valueOf(stored.value().get("name")),
                        stored.id()))
                .toList();
    }

    @Override
    public boolean holds(CloudSuffix suffix, String name, ArmResourceId owner) {
        return suffix == CloudSuffix.APPCONFIG && stores.get(owner)
                .filter(stored -> name.equalsIgnoreCase(String.valueOf(stored.value().get("name")))).isPresent();
    }

    @Override
    public void clear() {
        stores.clear();
        deletedStores.clear();
        operations.clear();
    }

    // ── Request reading ──────────────────────────────────────────────────────

    private String location(AzureRequest req, Map<String, Object> body) {
        if (req.armCall() != null && req.armCall().normalizedLocation() != null) {
            return req.armCall().normalizedLocation();
        }
        String sent = ArmJson.string(body, "location", null);
        return sent == null ? defaults.defaultLocation(req.scope()) : CloudCatalog.normalizeLocation(cloud(req), sent);
    }

    private static CloudProfile cloud(AzureRequest req) {
        return req.scope() == null ? CloudCatalog.forNameOrPublic(CloudCatalog.PUBLIC_CLOUD) : req.scope().cloud();
    }

    private static Map<String, String> stringTags(Object tags) {
        Map<String, String> strings = new LinkedHashMap<>();
        ArmJson.cast(tags).forEach((key, value) -> strings.put(key, String.valueOf(value)));
        return strings;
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

    // ── Responses ────────────────────────────────────────────────────────────

    private static Response ok(Object body) {
        return Response.ok(body).type("application/json").build();
    }

    private static Response notFound(ArmResourceId id) {
        return ArmErrors.notFound("The Resource '" + TYPE + "/" + id.name() + "' under resource group '"
                + id.resourceGroup() + "' was not found. For more details please go to "
                + "https://aka.ms/ARMResourceNotFoundFix");
    }

    private static Response unknownPath(List<String> tail) {
        return ArmErrors.notFound("Unknown Microsoft.AppConfiguration path: " + String.join("/", tail));
    }

    private static Response methodNotAllowed() {
        return Response.status(405).build();
    }
}
