package io.floci.az.services.graph;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.entra.DirectoryEntitySet;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.GraphDirectoryStore;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code PATCH v1.0/servicePrincipals/{id}} and {@code PATCH v1.0/servicePrincipals(appId='{appId}')}: the
 * properties named are replaced and the rest kept. {@code accountEnabled: false} disables the principal, and the
 * token endpoint then refuses its application under {@code validate-client-credentials}.
 */
final class GraphServicePrincipals {

    static final Pattern BY_APP_ID = Pattern.compile("(?i)^servicePrincipals\\(appId='([^']+)'\\)$");
    /** Properties the principal takes from its application or that have their own actions; a write is refused. */
    private static final Set<String> READ_ONLY = Set.of("id", "appId", "passwordCredentials", "deletedDateTime");

    private final GraphDirectoryStore store;
    private final ObjectMapper mapper;
    private final GraphResponses responses;
    private final String tenantId;

    GraphServicePrincipals(GraphDirectoryStore store, ObjectMapper mapper, GraphResponses responses, String tenantId) {
        this.store = store;
        this.mapper = mapper;
        this.responses = responses;
        this.tenantId = tenantId;
    }

    /** Routes a {@code servicePrincipals} path that names one principal; null when the path does not. */
    Response handle(AzureRequest request, String[] segments) {
        Matcher byAppId = BY_APP_ID.matcher(segments[0]);
        String key;
        boolean appId;
        if (segments.length == 1 && byAppId.matches()) {
            key = byAppId.group(1);
            appId = true;
        } else if (segments.length == 2 && segments[0].equals("servicePrincipals")) {
            key = segments[1];
            appId = false;
        } else {
            return null;
        }
        if (!request.method().equals("PATCH")) {
            return responses.methodNotAllowed();
        }
        return patch(request, key, appId);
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
            Optional<DirectoryObject> current = appId
                    ? store.findByAlternateKey(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, "appId", key)
                    : store.get(tenantId, DirectoryEntitySet.SERVICE_PRINCIPALS, key);
            if (current.isEmpty()) {
                return responses.notFound(key);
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
