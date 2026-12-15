package io.floci.az.services.graph;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.entra.DirectoryEntitySet;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.GraphDirectoryStore;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code GET} and {@code PATCH v1.0/servicePrincipals/{id}} and {@code servicePrincipals(appId='{appId}')}, and their
 * {@code addKey} and {@code removeKey} actions. A read answers Graph's default properties of a service principal, its
 * {@code accountEnabled} included, overlaid with the properties it was written with; the ones it takes from its
 * application ({@code appDisplayName}, {@code signInAudience}) come from the application of its {@code appId} in the
 * same tenant. A {@code $select} answers the properties it names, and only then a certificate's {@code key}. On a
 * patch the properties named are replaced and the rest kept. {@code accountEnabled: false} disables the principal, and
 * the token endpoint then refuses its application under {@code validate-client-credentials}. The principal's own
 * certificates ({@code keyCredentials}) are stored and answered as an application's ({@link GraphKeyCredentials}),
 * apart from its application's.
 */
final class GraphServicePrincipals {

    static final Pattern BY_APP_ID = Pattern.compile("(?i)^servicePrincipals\\(appId='([^']+)'\\)$");
    /** Properties the principal takes from its application or that have their own actions; a write is refused. */
    private static final Set<String> READ_ONLY = Set.of("id", "appId", "passwordCredentials", "deletedDateTime");

    private final GraphDirectoryStore store;
    private final ObjectMapper mapper;
    private final GraphResponses responses;
    private final String tenantId;
    private final String graphBase;
    private final GraphKeyCredentials keys;

    GraphServicePrincipals(GraphDirectoryStore store, ObjectMapper mapper, GraphResponses responses, String tenantId,
                           String graphBase) {
        this.store = store;
        this.mapper = mapper;
        this.responses = responses;
        this.tenantId = tenantId;
        this.graphBase = graphBase;
        this.keys = new GraphKeyCredentials(mapper, responses, graphBase);
    }

    /** Routes a {@code servicePrincipals} path that names one principal; null when the path does not. */
    Response handle(AzureRequest request, String[] segments) {
        Matcher byAppId = BY_APP_ID.matcher(segments[0]);
        String key;
        boolean appId;
        int actionAt;
        if (byAppId.matches()) {
            key = byAppId.group(1);
            appId = true;
            actionAt = 1;
        } else if (segments.length >= 2 && segments[0].equals("servicePrincipals")) {
            key = segments[1];
            appId = false;
            actionAt = 2;
        } else {
            return null;
        }
        if (segments.length > actionAt + 1) {
            return null;
        }
        if (segments.length == actionAt + 1) {
            return action(request, key, appId, segments[actionAt]);
        }
        return switch (request.method()) {
            case "GET" -> get(key, appId, request.queryParams().get("$select"));
            case "PATCH" -> patch(request, key, appId);
            default -> responses.methodNotAllowed();
        };
    }

    /** {@code addKey} and {@code removeKey}; null for another action, which this class does not route. */
    private Response action(AzureRequest request, String key, boolean appId, String action) {
        boolean add = action.equalsIgnoreCase("addKey");
        if (!add && !action.equalsIgnoreCase("removeKey")) {
            return null;
        }
        if (!request.method().equals("POST")) {
            return responses.methodNotAllowed();
        }
        Optional<DirectoryObject> principal = find(key, appId);
        if (principal.isEmpty()) {
            return responses.notFound(key);
        }
        String id = principal.get().id();
        return add
                ? keys.addKey(request, principal.get(), "ServicePrincipal", change -> update(id, change))
                : keys.removeKey(request, principal.get(), change -> update(id, change));
    }

    /** Applies {@code change} to the stored properties of the principal {@code id}; empty when it is gone. */
    private Optional<DirectoryObject> update(String id, Consumer<ObjectNode> change) {
        synchronized (store) {
            Optional<DirectoryObject> current = store.get(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, id);
            if (current.isEmpty()) {
                return Optional.empty();
            }
            ObjectNode props = current.get().props().deepCopy();
            change.accept(props);
            DirectoryObject updated = new DirectoryObject(id, tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS.setName(),
                    props, current.get().created());
            store.put(updated);
            return Optional.of(updated);
        }
    }

    private Optional<DirectoryObject> find(String key, boolean appId) {
        return appId
                ? store.findByAlternateKey(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, "appId", key)
                : store.get(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, key);
    }

    private Response get(String key, boolean appId, String select) {
        Optional<DirectoryObject> principal = find(key, appId);
        if (principal.isEmpty()) {
            return responses.notFound(key);
        }
        List<String> properties = GraphResponses.selection(select);
        if (!properties.isEmpty()) {
            return responses.selected(graphBase, "servicePrincipals", servicePrincipal(principal.get(), true),
                    properties);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("@odata.context", graphBase + "$metadata#servicePrincipals/$entity");
        body.putAll(servicePrincipal(principal.get(), false));
        return responses.json(200, body);
    }

    /**
     * The default properties of a service principal, in the order Graph answers them; its certificates' {@code key}s
     * only when {@code withKeys}.
     */
    private Map<String, Object> servicePrincipal(DirectoryObject principal, boolean withKeys) {
        String appId = principal.text("appId");
        Optional<DirectoryObject> application =
                store.findByAlternateKey(tenantId, DirectoryEntitySet.APPLICATIONS, "appId", appId);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", principal.id());
        body.put("deletedDateTime", null);
        body.put("accountEnabled", true);
        body.put("alternativeNames", List.of());
        body.put("appDisplayName", application.map(a -> a.text("displayName")).orElse(principal.text("displayName")));
        body.put("appDescription", null);
        body.put("appId", appId);
        body.put("applicationTemplateId", null);
        body.put("appOwnerOrganizationId", application.isPresent() ? tenantId : null);
        body.put("appRoleAssignmentRequired", false);
        body.put("createdByAppId", null);
        body.put("createdDateTime", principal.created() == null ? null
                : principal.created().truncatedTo(ChronoUnit.SECONDS).toString());
        body.put("description", null);
        body.put("disabledByMicrosoftStatus", null);
        body.put("displayName", principal.text("displayName"));
        body.put("homepage", null);
        body.put("isDisabled", null);
        body.put("loginUrl", null);
        body.put("logoutUrl", null);
        body.put("notes", null);
        body.put("notificationEmailAddresses", List.of());
        body.put("preferredSingleSignOnMode", null);
        body.put("preferredTokenSigningKeyThumbprint", null);
        body.put("replyUrls", List.of());
        body.put("servicePrincipalNames", List.of(appId));
        body.put("servicePrincipalType", "Application");
        body.put("signInAudience", application.map(a -> a.text("signInAudience")).orElse("AzureADMyOrg"));
        body.put("tags", List.of());
        body.put("tokenEncryptionKeyId", null);
        body.put("samlSingleSignOnSettings", null);
        body.put("addIns", List.of());
        body.put("appRoles", List.of());
        Map<String, Object> info = new LinkedHashMap<>();
        for (String property : List.of("logoUrl", "marketingUrl", "privacyStatementUrl", "supportUrl",
                "termsOfServiceUrl")) {
            info.put(property, null);
        }
        body.put("info", info);
        body.put("keyCredentials", List.of());
        body.put("oauth2PermissionScopes", List.of());
        body.put("passwordCredentials", List.of());
        body.put("resourceSpecificApplicationPermissions", List.of());
        Map<String, Object> publisher = new LinkedHashMap<>();
        publisher.put("displayName", null);
        publisher.put("verifiedPublisherId", null);
        publisher.put("addedDateTime", null);
        body.put("verifiedPublisher", publisher);
        principal.props().properties().iterator().forEachRemaining(field -> {
            if (!READ_ONLY.contains(field.getKey())) {
                body.put(field.getKey(), mapper.convertValue(field.getValue(), Object.class));
            }
        });
        body.put("keyCredentials", keys.shapes(principal.props().path(GraphDirectoryStore.KEY_CREDENTIALS), withKeys));
        return body;
    }

    private Response patch(AzureRequest request, String key, boolean appId) {
        Map<String, Object> body = responses.readObject(request);
        if (body == null) {
            return responses.badRequest("The request body is not valid JSON.");
        }
        Optional<String> readOnly = body.keySet().stream().filter(READ_ONLY::contains).findFirst();
        if (readOnly.isPresent()) {
            return responses.badRequest("Property '" + readOnly.get() + "' is read-only and cannot be set.");
        }
        if (body.containsKey("accountEnabled") && !(body.get("accountEnabled") instanceof Boolean)) {
            return responses.badRequest(invalidValue("accountEnabled"));
        }
        if (body.containsKey("displayName") && !(body.get("displayName") instanceof String name && !name.isBlank())) {
            return responses.badRequest(invalidValue("displayName"));
        }
        synchronized (store) {
            Optional<DirectoryObject> current = find(key, appId);
            if (current.isEmpty()) {
                return responses.notFound(key);
            }
            Optional<String> invalidKeys = keys.write(body, current.get().props().get(GraphDirectoryStore.KEY_CREDENTIALS),
                    "ServicePrincipal");
            if (invalidKeys.isPresent()) {
                return responses.badRequest(invalidKeys.get());
            }
            ObjectNode props = current.get().props().deepCopy();
            for (Map.Entry<String, Object> entry : body.entrySet()) {
                if (entry.getKey().indexOf('@') >= 0) {
                    continue;
                }
                if (entry.getValue() == null) {
                    props.remove(entry.getKey());
                } else {
                    props.set(entry.getKey(), mapper.valueToTree(entry.getValue()));
                }
            }
            store.put(new DirectoryObject(current.get().id(), tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS.setName(),
                    props, current.get().created()));
        }
        return responses.noContent();
    }

    private static String invalidValue(String property) {
        return "Invalid value specified for property '" + property + "' of resource 'ServicePrincipal'.";
    }
}
