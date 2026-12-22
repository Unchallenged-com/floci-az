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
import io.floci.az.core.arm.StoreIndexSource;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.cloud.CloudDefaults;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.core.lifecycle.Resettable;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The {@code Microsoft.AppConfiguration} management plane: configuration stores and their access keys.
 *
 * <pre>
 *   PUT/GET/PATCH/DELETE .../configurationStores/{store}      GET .../configurationStores (resource group or subscription)
 *   POST                 .../configurationStores/{store}/listKeys | regenerateKey
 * </pre>
 *
 * <p>How floci-az departs from Azure:
 * <ul>
 *   <li>Every write is long-running in Azure. floci-az finishes it before answering, so the body already reads
 *       {@code Succeeded} and no polling header is sent.</li>
 *   <li>A store is the data-plane account of its name lowercase, served at {@code /{store}-appconfig}, which its
 *       {@code endpoint} answers. Deleting a store deletes its key-values at once: there is no soft delete.</li>
 *   <li>The format of an access key's value is the emulator's: 256 random bits, base64. Its id is 16 hexadecimal
 *       digits, as the REST spec's examples show, and stays when the key is regenerated.</li>
 * </ul>
 *
 * <p>The keys are those Learn's "Access Azure App Configuration using access keys" describes: two read-write and two
 * read-only, deleted when local authentication is disabled ({@code listKeys} then answers none) and generated anew when
 * it is enabled again.
 */
@ApplicationScoped
public class AppConfigArmService implements StoreIndexSource, Resettable {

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

    private final EmulatorConfig config;
    private final CloudDefaults defaults;
    private final AppConfigHandler dataPlane;
    private final AzureDirectory directory;
    private final ArmResourceStore<Map<String, Object>> stores;
    private final SecureRandom random = new SecureRandom();

    @Inject
    public AppConfigArmService(EmulatorConfig config, StorageFactory storageFactory, CloudDefaults defaults,
                               AppConfigHandler dataPlane, AzureDirectory directory) {
        this.config = config;
        this.directory = directory;
        this.defaults = defaults;
        this.dataPlane = dataPlane;
        this.stores = ArmResourceStore.create(storageFactory, STORE, TYPE, documentType(),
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
            case "DELETE" -> deleteStore(id);
            default -> methodNotAllowed();
        };
    }

    // ── Stores ───────────────────────────────────────────────────────────────

    /** {@code ConfigurationStores_Create}: {@code 201} for a new store, {@code 200} for an existing one. */
    private Response putStore(AzureRequest req, ArmResourceId id) {
        Map<String, Object> body = ArmJson.parseBodyStrict(req);
        String location = location(req, body);
        Map<String, Object> sentProperties = ArmJson.cast(body.get("properties"));
        ArmResourceStore.Written<Map<String, Object>> written = stores.createOrUpdate(id, existing -> {
            Map<String, Object> store = new LinkedHashMap<>();
            store.put("id", existing.map(AppConfigArmService::idOf).orElse(id.id()));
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
        return Response.status(written.created() ? 201 : 200).entity(storeBody(req, written.stored().value()))
                .type("application/json").build();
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

    /** {@code ConfigurationStores_Delete}: {@code 200} once the store and its key-values are gone, {@code 204} for none. */
    private Response deleteStore(ArmResourceId id) {
        Optional<ArmResourceStore.Stored<Map<String, Object>>> deleted = stores.delete(id);
        if (deleted.isEmpty()) {
            return Response.noContent().build();
        }
        dataPlane.dropAccount(dataPlaneAccount(String.valueOf(deleted.get().value().get("name"))));
        LOG.infov("ARM: deleted App Configuration store {0}", id.id());
        return Response.ok().build();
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

    // ── For the data plane's caller check ────────────────────────────────────

    /** The access keys of the store whose data-plane account is {@code account}; none for an account with no store. */
    public synchronized List<Map<String, Object>> dataPlaneKeys(String account) {
        return storeOf(account).map(AppConfigArmService::keys).orElse(List.of());
    }

    /** The tenant of the subscription holding the store whose data-plane account is {@code account}. */
    public synchronized Optional<String> dataPlaneTenant(String account) {
        return storeOf(account).map(store -> directory.tenantOfSubscription(
                ArmResourceId.parse(idOf(store)).map(ArmResourceId::subscriptionId).orElse("")));
    }

    /** The ARM id of the store whose data-plane account is {@code account}: the scope its data roles are held at. */
    public synchronized Optional<String> dataPlaneStoreId(String account) {
        return storeOf(account).map(AppConfigArmService::idOf);
    }

    /** The store {@code account} names, in any case: on Azure it is a host name, which DNS reads case-insensitively. */
    private Optional<Map<String, Object>> storeOf(String account) {
        String wanted = dataPlaneAccount(account);
        return stores.all().stream().map(ArmResourceStore.Stored::value)
                .filter(store -> dataPlaneAccount(String.valueOf(store.get("name"))).equals(wanted))
                .findFirst();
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
    public void clear() {
        stores.clear();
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
