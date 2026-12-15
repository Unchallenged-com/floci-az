package io.floci.az.services.graph;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.entra.DirectoryObject;
import io.floci.az.services.entra.DirectoryReader;
import io.floci.az.services.entra.DirectoryReader.KeyCredential;
import io.floci.az.services.entra.GraphDirectoryStore;
import io.floci.az.services.entra.SignedJwt;
import io.floci.az.services.entra.X509Credentials;
import jakarta.ws.rs.core.Response;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The {@code keyCredentials} of an application or a service principal: how a written credential is stored, how it is
 * answered, and the {@code addKey} and {@code removeKey} actions with the proof of possession they take, which Graph
 * documents alike for both.
 *
 * <p>A credential is stored with its {@code key}, the certificate in base64, which Graph answers only to a
 * {@code $select} of {@code keyCredentials} on one object, and as null otherwise. What the write leaves out Graph
 * derives from the certificate: {@code customKeyIdentifier} is its SHA-1 thumbprint, {@code displayName} its subject,
 * {@code startDateTime} its {@code notBefore}, and {@code endDateTime} a year after the start. A credential written
 * back without its key, as a client that read the collection and appends to it sends it, keeps the stored one with
 * the same {@code keyId}.
 */
final class GraphKeyCredentials {

    /** The audience a proof of possession names: the directory's. */
    private static final String PROOF_AUDIENCE = "00000002-0000-0000-c000-000000000000";
    private static final int MAX_DISPLAY_NAME = 90;
    /** The clock skew a proof's {@code nbf} and {@code exp} are held to, as the token service allows a bearer token. */
    private static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
    private static final List<String> CERTIFICATE_TYPES = List.of("AsymmetricX509Cert", "X509CertAndPassword");

    private final ObjectMapper mapper;
    private final GraphResponses responses;
    private final String baseContext;

    GraphKeyCredentials(ObjectMapper mapper, GraphResponses responses, String baseContext) {
        this.mapper = mapper;
        this.responses = responses;
        this.baseContext = baseContext;
    }

    /**
     * Replaces a written {@code keyCredentials} in {@code body} with its stored form, against {@code stored}, the
     * collection the object of type {@code resource} holds; the refusal's message when a credential is not valid.
     */
    Optional<String> write(Map<String, Object> body, JsonNode stored, String resource) {
        if (body.get(GraphDirectoryStore.KEY_CREDENTIALS) == null) {
            return Optional.empty();
        }
        try {
            body.put(GraphDirectoryStore.KEY_CREDENTIALS, replace(body.get(GraphDirectoryStore.KEY_CREDENTIALS), stored,
                    resource));
            return Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.of(e.getMessage());
        }
    }

    /**
     * The stored form of a written {@code keyCredentials} collection; {@code stored} is the collection the object
     * holds, for credentials written back without their key.
     *
     * @throws IllegalArgumentException with Graph's message, when a credential is not valid
     */
    private ArrayNode replace(Object written, JsonNode stored, String resource) {
        if (!(written instanceof List<?> credentials)) {
            throw new IllegalArgumentException(invalidValue("keyCredentials", resource));
        }
        ArrayNode result = mapper.createArrayNode();
        for (Object credential : credentials) {
            if (!(credential instanceof Map<?, ?> given)) {
                throw new IllegalArgumentException(invalidValue("keyCredentials", resource));
            }
            result.add(given.get("key") == null ? kept(given, stored) : stored(given));
        }
        return result;
    }

    /** A credential written without its key: the stored one with the same {@code keyId}. */
    private ObjectNode kept(Map<?, ?> given, JsonNode stored) {
        if (given.get("keyId") instanceof String keyId && stored != null) {
            for (JsonNode credential : stored) {
                if (credential instanceof ObjectNode kept && keyId.equalsIgnoreCase(kept.path("keyId").asString(""))) {
                    return kept.deepCopy();
                }
            }
        }
        throw new IllegalArgumentException(requiredValue("key"));
    }

    /**
     * The stored form of one credential with its key, the properties it leaves out derived from its certificate.
     *
     * @throws IllegalArgumentException with Graph's message, when it is not valid
     */
    private ObjectNode stored(Map<?, ?> given) {
        for (String property : List.of("type", "usage", "key")) {
            if (!(given.get(property) instanceof String value) || value.isBlank()) {
                throw new IllegalArgumentException(requiredValue(property));
            }
        }
        String type = (String) given.get("type");
        String key = (String) given.get("key");
        X509Certificate certificate = null;
        if (CERTIFICATE_TYPES.stream().anyMatch(type::equalsIgnoreCase)) {
            certificate = X509Credentials.certificate(key)
                    .orElseThrow(() -> new IllegalArgumentException(invalidValue("key", "KeyCredential")));
        }
        Instant start = instant(given, "startDateTime",
                certificate == null ? Instant.now() : certificate.getNotBefore().toInstant());
        Instant end = instant(given, "endDateTime", start.atOffset(ZoneOffset.UTC).plusYears(1).toInstant());
        ObjectNode credential = mapper.createObjectNode();
        credential.put("customKeyIdentifier", given.get("customKeyIdentifier") instanceof String id ? id
                : certificate == null ? null : X509Credentials.sha1Thumbprint(certificate));
        String displayName = given.get("displayName") instanceof String name ? name
                : certificate == null ? null : X509Credentials.subject(certificate);
        credential.put("displayName", displayName == null || displayName.length() <= MAX_DISPLAY_NAME
                ? displayName : displayName.substring(0, MAX_DISPLAY_NAME));
        credential.put("endDateTime", end.toString());
        credential.put("key", key);
        credential.put("keyId", given.get("keyId") instanceof String keyId ? keyId : UUID.randomUUID().toString());
        credential.put("startDateTime", start.toString());
        credential.put("type", type);
        credential.put("usage", (String) given.get("usage"));
        return credential;
    }

    /**
     * {@code addKey} on {@code owner}, an object of type {@code resource}: a certificate ({@code AsymmetricX509Cert}
     * used to {@code Verify}) or a signing key ({@code X509CertAndPassword} used to {@code Sign}, with the password
     * of its key, which is not kept), added when the {@code proof} proves possession of a certificate the owner holds.
     * {@code update} applies a change to the owner's stored properties, and is empty when the owner is gone.
     */
    Response addKey(AzureRequest request, DirectoryObject owner, String resource,
                    Function<Consumer<ObjectNode>, Optional<DirectoryObject>> update) {
        Map<String, Object> body = responses.readObject(request);
        if (body == null) {
            return responses.badRequest("The request body is not valid JSON.");
        }
        if (!(body.get("keyCredential") instanceof Map<?, ?> given)) {
            return responses.badRequest(
                "A value is required for property 'keyCredential' of resource '" + resource + "'.");
        }
        ObjectNode credential;
        try {
            credential = stored(given);
        } catch (IllegalArgumentException e) {
            return responses.badRequest(e.getMessage());
        }
        String type = credential.get("type").asString();
        String usage = credential.get("usage").asString();
        boolean certificate = type.equalsIgnoreCase("AsymmetricX509Cert") && usage.equalsIgnoreCase("Verify");
        boolean signing = type.equalsIgnoreCase("X509CertAndPassword") && usage.equalsIgnoreCase("Sign");
        if (!certificate && !signing) {
            return responses.badRequest(invalidValue("type", "KeyCredential"));
        }
        if (signing && !(body.get("passwordCredential") instanceof Map<?, ?> password
                && password.get("secretText") instanceof String secret && !secret.isEmpty())) {
            return responses.badRequest(
                "A value is required for property 'passwordCredential' of resource '" + resource + "'.");
        }
        if (!proves(body.get("proof"), owner.id(), owner.props())) {
            return proofRefused();
        }
        Optional<DirectoryObject> updated = update.apply(current -> keyCredentials(current).add(credential));
        if (updated.isEmpty()) {
            return responses.notFound(owner.id());
        }
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("@odata.context", baseContext + "$metadata#microsoft.graph.keyCredential");
        response.putAll(shape(credential, false));
        return responses.json(200, response);
    }

    /**
     * {@code removeKey} on {@code owner}: the credential with the {@code keyId}, removed when the {@code proof} proves
     * possession; {@code update} as for {@link #addKey}.
     */
    Response removeKey(AzureRequest request, DirectoryObject owner,
                       Function<Consumer<ObjectNode>, Optional<DirectoryObject>> update) {
        Map<String, Object> body = responses.readObject(request);
        if (body == null) {
            return responses.badRequest("The request body is not valid JSON.");
        }
        if (!(body.get("keyId") instanceof String keyId)) {
            return responses.badRequest("A keyId is required.");
        }
        if (!proves(body.get("proof"), owner.id(), owner.props())) {
            return proofRefused();
        }
        boolean[] removed = {false};
        Optional<DirectoryObject> updated = update.apply(current -> {
            ArrayNode credentials = keyCredentials(current);
            for (int i = credentials.size() - 1; i >= 0; i--) {
                if (keyId.equalsIgnoreCase(credentials.get(i).path("keyId").asString(""))) {
                    credentials.remove(i);
                    removed[0] = true;
                }
            }
        });
        if (updated.isEmpty()) {
            return responses.notFound(owner.id());
        }
        if (!removed[0]) {
            return responses.error(404, "Request_ResourceNotFound", "No key credential found with key id '" + keyId + "'.");
        }
        return responses.noContent();
    }

    /**
     * A proof of possession that is missing, malformed or proves no certificate of the owner. Graph documents
     * {@code Authentication_MissingOrMalformed} for a malformed proof; its status and message are those of the
     * directory's error reference for that code.
     */
    private Response proofRefused() {
        return responses.error(401, "Authentication_MissingOrMalformed", "Access Token missing or malformed.");
    }

    private static ArrayNode keyCredentials(ObjectNode props) {
        JsonNode existing = props.get(GraphDirectoryStore.KEY_CREDENTIALS);
        if (existing instanceof ArrayNode array) {
            return array;
        }
        return props.putArray(GraphDirectoryStore.KEY_CREDENTIALS);
    }

    /** A stored credential as Graph answers it; its {@code key} only when {@code withKey}. */
    private Map<String, Object> shape(JsonNode credential, boolean withKey) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (String property : List.of("customKeyIdentifier", "displayName", "endDateTime", "key", "keyId",
                "startDateTime", "type", "usage")) {
            JsonNode value = credential.get(property);
            boolean answered = withKey || !property.equals("key");
            out.put(property, answered && value != null && !value.isNull() ? value.asString() : null);
        }
        return out;
    }

    /** The stored collection as Graph answers it. */
    List<Map<String, Object>> shapes(JsonNode credentials, boolean withKeys) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (JsonNode credential : credentials) {
            out.add(shape(credential, withKeys));
        }
        return out;
    }

    /**
     * Whether {@code proof} proves possession of one of the owner's valid certificates: a JWT signed with the key of
     * one of its {@code AsymmetricX509Cert} credentials valid now, naming {@link #PROOF_AUDIENCE} as its {@code aud}
     * and the owner's object id as its {@code iss}, inside its {@code nbf} and {@code exp}.
     */
    private boolean proves(Object proof, String ownerId, JsonNode ownerProps) {
        Optional<SignedJwt> parsed = proof instanceof String text ? SignedJwt.parse(text) : Optional.empty();
        if (parsed.isEmpty()) {
            return false;
        }
        SignedJwt jwt = parsed.get();
        Instant now = Instant.now();
        Instant notBefore = jwt.time("nbf");
        Instant expires = jwt.time("exp");
        if (!jwt.hasAudience(PROOF_AUDIENCE) || !ownerId.equalsIgnoreCase(jwt.claim("iss"))
                || notBefore == null || expires == null
                || now.plus(CLOCK_SKEW).isBefore(notBefore) || now.isAfter(expires.plus(CLOCK_SKEW))) {
            return false;
        }
        Optional<String> thumbprint = jwt.thumbprint();
        return DirectoryReader.keyCredentials(ownerProps).stream()
                .filter(KeyCredential::verifies)
                .filter(key -> key.validAt(now))
                .filter(key -> thumbprint.map(key::hasThumbprint).orElse(true))
                .anyMatch(key -> jwt.verifiedBy(key.certificate().getPublicKey()));
    }

    private static Instant instant(Map<?, ?> given, String property, Instant fallback) {
        Object value = given.get(property);
        if (value == null) {
            return fallback;
        }
        try {
            return OffsetDateTime.parse((String) value).toInstant();
        } catch (DateTimeParseException | ClassCastException e) {
            throw new IllegalArgumentException(invalidValue(property, "KeyCredential"));
        }
    }

    private static String requiredValue(String property) {
        return "A value is required for property '" + property + "' of resource 'KeyCredential'.";
    }

    private static String invalidValue(String property, String resource) {
        return "Invalid value specified for property '" + property + "' of resource '" + resource + "'.";
    }
}
