package io.floci.az.services.graph;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.entra.DirectoryEntitySet;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.GraphDirectoryStore;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * {@code v1.0/users}: list, create, get, update and delete users, and {@code revokeSignInSessions}.
 *
 * <p>The list and a get answer Graph's default user properties, a get with {@code $select} the properties it names.
 * A create needs the properties the create reference marks required and stores every writable property it is sent;
 * an update replaces the properties it names and keeps the rest. A password is stored only as a hash and never
 * answered. {@code revokeSignInSessions} moves the user's {@code signInSessionsValidFromDateTime} to now, which the
 * token endpoint holds refresh tokens against. A deleted user is gone at once, with its group memberships and
 * ownerships; this emulator serves no {@code deletedItems} to restore it from.
 */
final class GraphUsers {

    /** The properties the create reference marks required, in the order they are checked. */
    private static final List<String> REQUIRED = List.of("accountEnabled", "displayName", "mailNickname",
            "passwordProfile", "userPrincipalName");
    /** Properties Graph computes; a write that names one leaves it as it is. */
    private static final Set<String> READ_ONLY = Set.of("id", "createdDateTime", "deletedDateTime",
            "lastPasswordChangeDateTime", GraphDirectoryStore.SIGN_IN_SESSIONS_VALID_FROM);
    /** The writable properties of a {@code passwordProfile}. */
    private static final Set<String> PASSWORD_PROFILE = Set.of("password", "forceChangePasswordNextSignIn",
            "forceChangePasswordNextSignInWithMfa");
    /** The default properties of a user after {@code businessPhones}, in the order the list reference shows them. */
    private static final List<String> DEFAULT_PROPERTIES = List.of("displayName", "givenName", "jobTitle", "mail",
            "mobilePhone", "officeLocation", "preferredLanguage", "surname", "userPrincipalName");

    /** Entra's username policy: these characters before the {@code @}, at most 64 of them, then at most 48. */
    private static final Pattern ALIAS = Pattern.compile("[A-Za-z0-9'._!#^~-]{1,64}");
    private static final Pattern DOMAIN = Pattern.compile("[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*");
    private static final int MAX_DOMAIN = 48;
    private static final int MAX_USER_PRINCIPAL_NAME = 113;

    /** Entra's password policy: 8 to 256 of these characters, from at least three of the four kinds. */
    private static final Pattern PASSWORD_CHARACTERS =
            Pattern.compile("[A-Za-z0-9@#$%^&*_!+=\\[\\]{}|\\\\:',.?/`~\"();<> -]{8,256}");
    private static final List<Pattern> PASSWORD_KINDS = List.of(Pattern.compile("[a-z]"), Pattern.compile("[A-Z]"),
            Pattern.compile("[0-9]"), Pattern.compile("[^A-Za-z0-9]"));
    private static final int PASSWORD_KINDS_REQUIRED = 3;

    private final GraphDirectoryStore store;
    private final ObjectMapper mapper;
    private final GraphResponses responses;
    private final String tenantId;
    private final String graphBase;

    GraphUsers(GraphDirectoryStore store, ObjectMapper mapper, GraphResponses responses, String tenantId,
               String graphBase) {
        this.store = store;
        this.mapper = mapper;
        this.responses = responses;
        this.tenantId = tenantId;
        this.graphBase = graphBase;
    }

    Response list(AzureRequest request) {
        Predicate<DirectoryObject> filter;
        try {
            filter = DirectoryFilter.USERS.compile(request.queryParams().get("$filter"));
        } catch (IllegalArgumentException e) {
            return responses.badRequest(e.getMessage());
        }
        List<Map<String, Object>> users = store.list(tenantId, DirectoryEntitySet.USERS).stream()
                .filter(filter)
                .sorted(Comparator.comparing(DirectoryObject::id))
                .map(this::user)
                .toList();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("@odata.context", graphBase + "$metadata#users");
        body.put("value", users);
        return responses.json(200, body);
    }

    Response create(AzureRequest request) {
        Map<String, Object> body = responses.readObject(request);
        if (body == null) {
            return responses.badRequest("The request body is not valid JSON.");
        }
        for (String property : REQUIRED) {
            if (body.get(property) == null) {
                return responses.badRequest(requiredValue(property));
            }
        }
        Optional<String> invalid = invalidValue(body);
        if (invalid.isPresent()) {
            return responses.badRequest(invalid.get());
        }
        if (((Map<?, ?>) body.get(GraphDirectoryStore.PASSWORD_PROFILE)).get("password") == null) {
            return responses.badRequest(invalidValue(GraphDirectoryStore.PASSWORD_PROFILE));
        }
        String id = UUID.randomUUID().toString();
        ObjectNode props = mapper.createObjectNode();
        writeProperties(props, body);
        DirectoryObject created;
        synchronized (store) {
            if (store.findByAlternateKey(tenantId, DirectoryEntitySet.USERS, "userPrincipalName",
                    (String) body.get("userPrincipalName")).isPresent()) {
                return responses.conflict("userPrincipalName");
            }
            store.put(new DirectoryObject(id, tenantId, DirectoryEntitySet.USERS.setName(), props, null));
            created = store.get(tenantId, DirectoryEntitySet.USERS, id).orElseThrow();
        }
        // Graph answers a created user with its id first, then the default properties.
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("@odata.context", graphBase + "$metadata#users/$entity");
        answer.put("id", id);
        Map<String, Object> user = user(created);
        user.remove("id");
        answer.putAll(user);
        return responses.json(201, answer);
    }

    Response get(String idOrPrincipalName, AzureRequest request) {
        Optional<DirectoryObject> user = find(idOrPrincipalName);
        if (user.isEmpty()) {
            return responses.notFound(idOrPrincipalName);
        }
        String select = request.queryParams().get("$select");
        Map<String, Object> body = new LinkedHashMap<>();
        if (select == null || select.isBlank()) {
            body.put("@odata.context", graphBase + "$metadata#users/$entity");
            body.putAll(user(user.get()));
            return responses.json(200, body);
        }
        List<String> properties = new ArrayList<>();
        for (String property : select.split(",")) {
            if (!property.isBlank()) {
                properties.add(property.trim());
            }
        }
        body.put("@odata.context", graphBase + "$metadata#users(" + String.join(",", properties) + ")/$entity");
        for (String property : properties) {
            body.put(property, selected(user.get(), property));
        }
        return responses.json(200, body);
    }

    Response patch(String idOrPrincipalName, AzureRequest request) {
        Map<String, Object> body = responses.readObject(request);
        if (body == null) {
            return responses.badRequest("The request body is not valid JSON.");
        }
        Optional<String> invalid = invalidValue(body);
        if (invalid.isPresent()) {
            return responses.badRequest(invalid.get());
        }
        synchronized (store) {
            Optional<DirectoryObject> current = find(idOrPrincipalName);
            if (current.isEmpty()) {
                return responses.notFound(idOrPrincipalName);
            }
            if (body.get("userPrincipalName") instanceof String principalName) {
                Optional<DirectoryObject> holder = store.findByAlternateKey(tenantId, DirectoryEntitySet.USERS,
                        "userPrincipalName", principalName);
                if (holder.isPresent() && !holder.get().id().equals(current.get().id())) {
                    return responses.conflict("userPrincipalName");
                }
            }
            ObjectNode props = current.get().props().deepCopy();
            writeProperties(props, body);
            store.put(new DirectoryObject(current.get().id(), tenantId, DirectoryEntitySet.USERS.setName(), props,
                    current.get().created()));
        }
        return responses.noContent();
    }

    Response revokeSignInSessions(String idOrPrincipalName) {
        synchronized (store) {
            Optional<DirectoryObject> current = find(idOrPrincipalName);
            if (current.isEmpty()) {
                return responses.notFound(idOrPrincipalName);
            }
            // Kept to the instant, so that a sign-in in the same second after the revocation is not revoked with it.
            ObjectNode props = current.get().props().deepCopy();
            props.put(GraphDirectoryStore.SIGN_IN_SESSIONS_VALID_FROM, Instant.now().toString());
            store.put(new DirectoryObject(current.get().id(), tenantId, DirectoryEntitySet.USERS.setName(), props,
                    current.get().created()));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("@odata.context", graphBase + "$metadata#Edm.Boolean");
        body.put("value", true);
        return responses.json(200, body);
    }

    Response delete(String idOrPrincipalName) {
        synchronized (store) {
            Optional<DirectoryObject> user = find(idOrPrincipalName);
            if (user.isEmpty()) {
                return responses.notFound(idOrPrincipalName);
            }
            String id = user.get().id();
            for (String navigation : List.of(GraphDirectoryStore.MEMBERS, GraphDirectoryStore.OWNERS)) {
                for (String source : store.linkSources(tenantId, navigation, id)) {
                    store.removeLink(tenantId, source, navigation, id);
                }
            }
            store.delete(tenantId, DirectoryEntitySet.USERS, id);
        }
        return responses.noContent();
    }

    private Optional<DirectoryObject> find(String idOrPrincipalName) {
        return store.get(tenantId, DirectoryEntitySet.USERS, idOrPrincipalName)
                .or(() -> store.findByAlternateKey(tenantId, DirectoryEntitySet.USERS, "userPrincipalName",
                        idOrPrincipalName));
    }

    // ── Validation ───────────────────────────────────────────────────────────────

    /** The message refusing the first property of {@code body} that holds a value Graph does not accept. */
    private static Optional<String> invalidValue(Map<String, Object> body) {
        if (body.containsKey("accountEnabled") && !(body.get("accountEnabled") instanceof Boolean)) {
            return Optional.of(invalidValue("accountEnabled"));
        }
        // A display name is required on create and cannot be cleared on update.
        if (body.containsKey("displayName") && !validString(body.get("displayName"), GraphGroups.MAX_DISPLAY_NAME)) {
            return Optional.of(invalidValue("displayName"));
        }
        if (body.containsKey("mailNickname") && !(validString(body.get("mailNickname"), GraphGroups.MAX_MAIL_NICKNAME)
                && GraphGroups.MAIL_NICKNAME.matcher((String) body.get("mailNickname")).matches())) {
            return Optional.of(invalidValue("mailNickname"));
        }
        if (body.containsKey("userPrincipalName") && !validPrincipalName(body.get("userPrincipalName"))) {
            return Optional.of("Property userPrincipalName is invalid.");
        }
        if (body.containsKey(GraphDirectoryStore.PASSWORD_PROFILE)) {
            if (!(body.get(GraphDirectoryStore.PASSWORD_PROFILE) instanceof Map<?, ?> profile)
                    || !validProfile(profile)) {
                return Optional.of(invalidValue(GraphDirectoryStore.PASSWORD_PROFILE));
            }
            if (profile.get("password") instanceof String password && !compliant(password)) {
                return Optional.of("The specified password does not comply with password complexity requirements. "
                        + "Please provide a different password.");
            }
        }
        return Optional.empty();
    }

    private static boolean validString(Object value, int maxLength) {
        return value instanceof String text && !text.isBlank() && text.length() <= maxLength;
    }

    private static boolean validPrincipalName(Object value) {
        if (!(value instanceof String name) || name.length() > MAX_USER_PRINCIPAL_NAME) {
            return false;
        }
        int at = name.indexOf('@');
        if (at < 0 || at != name.lastIndexOf('@')) {
            return false;
        }
        String alias = name.substring(0, at);
        String domain = name.substring(at + 1);
        return ALIAS.matcher(alias).matches() && !alias.endsWith(".")
                && domain.length() <= MAX_DOMAIN && DOMAIN.matcher(domain).matches();
    }

    /** A profile names only its writable properties: a non-null string password and boolean flags. */
    private static boolean validProfile(Map<?, ?> profile) {
        for (Map.Entry<?, ?> entry : profile.entrySet()) {
            String name = String.valueOf(entry.getKey());
            Object value = entry.getValue();
            boolean valid = name.equals("password") ? value instanceof String
                    : PASSWORD_PROFILE.contains(name) && (value == null || value instanceof Boolean);
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    private static boolean compliant(String password) {
        return PASSWORD_CHARACTERS.matcher(password).matches()
                && PASSWORD_KINDS.stream().filter(kind -> kind.matcher(password).find()).count()
                        >= PASSWORD_KINDS_REQUIRED;
    }

    private static String requiredValue(String property) {
        return "A value is required for property '" + property + "' of resource 'User'.";
    }

    private static String invalidValue(String property) {
        return "Invalid value specified for property '" + property + "' of resource 'User'.";
    }

    // ── Writes ───────────────────────────────────────────────────────────────────

    /**
     * Writes every property of {@code body} onto {@code props}, a null clearing it; read-only properties and OData
     * annotations are left out. A {@code passwordProfile} is merged into the stored one, so that a flag can be set
     * without resetting the password; a new password replaces the stored hash when the store writes the user.
     */
    private void writeProperties(ObjectNode props, Map<String, Object> body) {
        for (Map.Entry<String, Object> entry : body.entrySet()) {
            String key = entry.getKey();
            if (key.indexOf('@') >= 0 || READ_ONLY.contains(key)) {
                continue;
            }
            if (key.equals(GraphDirectoryStore.PASSWORD_PROFILE)) {
                ObjectNode profile = props.get(key) instanceof ObjectNode existing ? existing : props.putObject(key);
                ((Map<?, ?>) entry.getValue()).forEach((name, value) -> {
                    if (value == null) {
                        profile.remove(String.valueOf(name));
                    } else {
                        profile.set(String.valueOf(name), mapper.valueToTree(value));
                    }
                });
            } else if (entry.getValue() == null) {
                props.remove(key);
            } else {
                props.set(key, mapper.valueToTree(entry.getValue()));
            }
        }
    }

    // ── Shapes ───────────────────────────────────────────────────────────────────

    /** The Graph {@code user} resource with the default properties a collection answers. */
    private Map<String, Object> user(DirectoryObject user) {
        JsonNode props = user.props();
        Map<String, Object> body = new LinkedHashMap<>();
        Object phones = value(props, "businessPhones");
        body.put("businessPhones", phones == null ? List.of() : phones);
        for (String property : DEFAULT_PROPERTIES) {
            body.put(property, value(props, property));
        }
        body.put("id", user.id());
        return body;
    }

    /**
     * One property a {@code $select} names. Graph never answers a password, so {@code passwordProfile} is null; an
     * account is enabled unless it was disabled; date-times are to the second, as Graph writes them.
     */
    private Object selected(DirectoryObject user, String property) {
        return switch (property) {
            case "id" -> user.id();
            case "createdDateTime" -> user.created() == null ? null
                    : user.created().truncatedTo(ChronoUnit.SECONDS).toString();
            case "accountEnabled" -> user.props().path("accountEnabled").asBoolean(true);
            case GraphDirectoryStore.PASSWORD_PROFILE -> null;
            case GraphDirectoryStore.SIGN_IN_SESSIONS_VALID_FROM ->
                    toTheSecond(user.text(GraphDirectoryStore.SIGN_IN_SESSIONS_VALID_FROM));
            default -> value(user.props(), property);
        };
    }

    private static String toTheSecond(String instant) {
        try {
            return instant == null ? null : Instant.parse(instant).truncatedTo(ChronoUnit.SECONDS).toString();
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private Object value(JsonNode props, String property) {
        JsonNode node = props.get(property);
        return node == null || node.isNull() ? null : mapper.convertValue(node, Object.class);
    }
}
