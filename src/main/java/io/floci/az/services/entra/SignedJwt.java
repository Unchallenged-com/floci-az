package io.floci.az.services.entra;

import io.floci.az.core.JacksonConfig;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

/**
 * A compact JWS a client signed with one of its certificates: a {@code client_assertion} (RFC 7523) or the
 * proof of possession Graph's {@code addKey} and {@code removeKey} take. It names its certificate by the
 * {@code x5t} (SHA-1) or {@code x5t#S256} (SHA-256) thumbprint header; {@link #verifiedBy} checks the signature
 * with that certificate's key, for RS256 and PS256 (the RSA algorithms Entra's certificate credentials take)
 * and ES256, ES384 and ES512 (an EC certificate's).
 */
public final class SignedJwt {

    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    private final JsonNode header;
    private final JsonNode claims;
    private final byte[] signingInput;
    private final byte[] signature;

    private SignedJwt(JsonNode header, JsonNode claims, byte[] signingInput, byte[] signature) {
        this.header = header;
        this.claims = claims;
        this.signingInput = signingInput;
        this.signature = signature;
    }

    /** The token, or empty when it is not three base64url parts whose first two are JSON objects. */
    public static Optional<SignedJwt> parse(String compact) {
        if (compact == null) {
            return Optional.empty();
        }
        String[] parts = compact.trim().split("\\.", -1);
        if (parts.length != 3 || parts[2].isEmpty()) {
            return Optional.empty();
        }
        try {
            JsonNode header = MAPPER.readTree(Base64.getUrlDecoder().decode(parts[0]));
            JsonNode claims = MAPPER.readTree(Base64.getUrlDecoder().decode(parts[1]));
            if (!header.isObject() || !claims.isObject()) {
                return Optional.empty();
            }
            byte[] input = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
            return Optional.of(new SignedJwt(header, claims, input, Base64.getUrlDecoder().decode(parts[2])));
        } catch (IllegalArgumentException | JacksonException e) {
            return Optional.empty();
        }
    }

    /** A string claim, or null. */
    public String claim(String name) {
        JsonNode value = claims.get(name);
        return value != null && value.isString() ? value.asString() : null;
    }

    /** A NumericDate claim ({@code exp}, {@code nbf}), or null when absent or not a number. */
    public Instant time(String name) {
        JsonNode value = claims.get(name);
        return value != null && value.isNumber() ? Instant.ofEpochSecond(value.asLong()) : null;
    }

    /** Whether the {@code aud} claim, a string or an array of them, names {@code audience}. */
    public boolean hasAudience(String audience) {
        JsonNode aud = claims.get("aud");
        if (aud == null) {
            return false;
        }
        if (aud.isString()) {
            return aud.asString().equalsIgnoreCase(audience);
        }
        for (JsonNode value : aud) {
            if (value.isString() && value.asString().equalsIgnoreCase(audience)) {
                return true;
            }
        }
        return false;
    }

    /** The certificate thumbprint the header names, in upper-case hex: {@code x5t#S256} first, then {@code x5t}. */
    public Optional<String> thumbprint() {
        return headerThumbprint("x5t#S256").or(() -> headerThumbprint("x5t"));
    }

    private Optional<String> headerThumbprint(String name) {
        JsonNode value = header.get(name);
        if (value == null || !value.isString() || value.asString().isEmpty()) {
            return Optional.empty();
        }
        try {
            return Optional.of(HexFormat.of().withUpperCase().formatHex(Base64.getUrlDecoder().decode(value.asString())));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** Whether {@code key} made the signature with the header's algorithm; false for any other algorithm. */
    public boolean verifiedBy(PublicKey key) {
        JsonNode alg = header.get("alg");
        String algorithm = alg != null && alg.isString() ? alg.asString() : "";
        try {
            Signature verifier = switch (algorithm) {
                case "RS256" -> Signature.getInstance("SHA256withRSA");
                case "PS256" -> {
                    Signature pss = Signature.getInstance("RSASSA-PSS");
                    pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                    yield pss;
                }
                case "ES256" -> Signature.getInstance("SHA256withECDSAinP1363Format");
                case "ES384" -> Signature.getInstance("SHA384withECDSAinP1363Format");
                case "ES512" -> Signature.getInstance("SHA512withECDSAinP1363Format");
                default -> null;
            };
            if (verifier == null) {
                return false;
            }
            verifier.initVerify(key);
            verifier.update(signingInput);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            // A key of another type than the algorithm's, or a signature of the wrong length.
            return false;
        }
    }
}
