package io.floci.az.services.graph;

import io.floci.az.services.entra.DirectoryReader;
import io.floci.az.services.entra.DirectoryReader.KeyCredential;
import io.floci.az.services.entra.SignedJwt;
import io.floci.az.services.entra.X509Credentials;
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

/**
 * An application's {@code keyCredentials}: how a written credential is stored, how it is answered, and the proof of
 * possession {@code addKey} and {@code removeKey} take.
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
    static final String PROOF_AUDIENCE = "00000002-0000-0000-c000-000000000000";
    private static final int MAX_DISPLAY_NAME = 90;
    /** The clock skew a proof's {@code nbf} and {@code exp} are held to, as the token service allows a bearer token. */
    private static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
    private static final List<String> CERTIFICATE_TYPES = List.of("AsymmetricX509Cert", "X509CertAndPassword");

    private final ObjectMapper mapper;

    GraphKeyCredentials(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    /**
     * The stored form of a written {@code keyCredentials} collection; {@code stored} is the collection the
     * application holds, for credentials written back without their key.
     *
     * @throws IllegalArgumentException with Graph's message, when a credential is not valid
     */
    ArrayNode replace(Object written, JsonNode stored) {
        if (!(written instanceof List<?> credentials)) {
            throw new IllegalArgumentException(invalidValue("keyCredentials", "Application"));
        }
        ArrayNode result = mapper.createArrayNode();
        for (Object credential : credentials) {
            if (!(credential instanceof Map<?, ?> given)) {
                throw new IllegalArgumentException(invalidValue("keyCredentials", "Application"));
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
    ObjectNode stored(Map<?, ?> given) {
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

    /** A stored credential as Graph answers it; its {@code key} only when {@code withKey}. */
    Map<String, Object> shape(JsonNode credential, boolean withKey) {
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
     * Whether {@code proof} proves possession of one of the application's valid certificates: a JWT signed with the
     * key of one of its {@code AsymmetricX509Cert} credentials valid now, naming {@link #PROOF_AUDIENCE} as its
     * {@code aud} and the application's object id as its {@code iss}, inside its {@code nbf} and {@code exp}.
     */
    boolean proves(Object proof, String applicationId, JsonNode applicationProps) {
        Optional<SignedJwt> parsed = proof instanceof String text ? SignedJwt.parse(text) : Optional.empty();
        if (parsed.isEmpty()) {
            return false;
        }
        SignedJwt jwt = parsed.get();
        Instant now = Instant.now();
        Instant notBefore = jwt.time("nbf");
        Instant expires = jwt.time("exp");
        if (!jwt.hasAudience(PROOF_AUDIENCE) || !applicationId.equalsIgnoreCase(jwt.claim("iss"))
                || notBefore == null || expires == null
                || now.plus(CLOCK_SKEW).isBefore(notBefore) || now.isAfter(expires.plus(CLOCK_SKEW))) {
            return false;
        }
        Optional<String> thumbprint = jwt.thumbprint();
        return DirectoryReader.keyCredentials(applicationProps).stream()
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

    static String requiredValue(String property) {
        return "A value is required for property '" + property + "' of resource 'KeyCredential'.";
    }

    static String invalidValue(String property, String resource) {
        return "Invalid value specified for property '" + property + "' of resource '" + resource + "'.";
    }
}
