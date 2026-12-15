package io.floci.az.testing;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

/**
 * A self-signed RSA certificate and its private key, as a client holds them to authenticate with a
 * {@code client_assertion} or to prove possession for Graph's {@code addKey} and {@code removeKey}.
 */
public final class ClientCertificate {

    private static final Base64.Encoder URL = Base64.getUrlEncoder().withoutPadding();

    private final KeyPair keyPair;
    private final X509Certificate certificate;

    private ClientCertificate(KeyPair keyPair, X509Certificate certificate) {
        this.keyPair = keyPair;
        this.certificate = certificate;
    }

    /** A certificate for {@code subject} (an X.500 name, RDNs in encoding order), valid for a year from now. */
    public static ClientCertificate create(String subject) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(2048);
            KeyPair keyPair = generator.generateKeyPair();
            Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
            X500Name name = new X500Name(subject);
            JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
                    BigInteger.valueOf(now.toEpochMilli()), Date.from(now.minus(1, ChronoUnit.HOURS)),
                    Date.from(now.plus(365, ChronoUnit.DAYS)), name, keyPair.getPublic());
            X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(
                    builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate())));
            return new ClientCertificate(keyPair, certificate);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public X509Certificate certificate() {
        return certificate;
    }

    /** The certificate as a {@code keyCredential}'s {@code key}: its DER in base64. */
    public String key() {
        try {
            return Base64.getEncoder().encodeToString(certificate.getEncoded());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The SHA-1 thumbprint in upper-case hex, as Graph's {@code customKeyIdentifier} shows it. */
    public String thumbprint() {
        return HexFormat.of().withUpperCase().formatHex(digest("SHA-1"));
    }

    /** The {@code x5t} header value: the SHA-1 thumbprint in base64url. */
    public String x5t() {
        return URL.encodeToString(digest("SHA-1"));
    }

    /** The {@code x5t#S256} header value: the SHA-256 thumbprint in base64url. */
    public String x5tS256() {
        return URL.encodeToString(digest("SHA-256"));
    }

    /** A client assertion as MSAL builds one: RS256, {@code x5t}, {@code iss} and {@code sub} the client id. */
    public String assertion(String clientId, String audience) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("aud", audience);
        claims.put("iss", clientId);
        claims.put("sub", clientId);
        claims.put("jti", UUID.randomUUID().toString());
        claims.put("nbf", now);
        claims.put("exp", now + 600);
        return sign(header("RS256", "x5t", x5t()), claims);
    }

    /** A proof of possession as Graph's key-rolling sample builds one: {@code aud} the directory, {@code iss} the object id. */
    public String proof(String objectId) {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("aud", "00000002-0000-0000-c000-000000000000");
        claims.put("iss", objectId);
        claims.put("nbf", now);
        claims.put("exp", now + 600);
        return sign(header("RS256", "x5t", x5t()), claims);
    }

    /** A JWS header with {@code alg}, {@code typ} and one thumbprint header; a null name leaves the thumbprint out. */
    public static Map<String, Object> header(String alg, String thumbprintHeader, String thumbprint) {
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg);
        header.put("typ", "JWT");
        if (thumbprintHeader != null) {
            header.put(thumbprintHeader, thumbprint);
        }
        return header;
    }

    /** A compact JWS of {@code claims} signed with this certificate's key, RS256 or PS256 as the header says. */
    public String sign(Map<String, Object> header, Map<String, Object> claims) {
        String input = URL.encodeToString(json(header).getBytes(StandardCharsets.UTF_8)) + "."
                + URL.encodeToString(json(claims).getBytes(StandardCharsets.UTF_8));
        try {
            Signature signer;
            if ("PS256".equals(header.get("alg"))) {
                signer = Signature.getInstance("RSASSA-PSS");
                signer.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            } else {
                signer = Signature.getInstance("SHA256withRSA");
            }
            signer.initSign(keyPair.getPrivate());
            signer.update(input.getBytes(StandardCharsets.US_ASCII));
            return input + "." + URL.encodeToString(signer.sign());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private byte[] digest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm).digest(certificate.getEncoded());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String json(Map<String, Object> values) {
        StringBuilder out = new StringBuilder("{");
        for (Map.Entry<String, Object> entry : values.entrySet()) {
            if (out.length() > 1) {
                out.append(',');
            }
            out.append('"').append(entry.getKey()).append("\":");
            Object value = entry.getValue();
            out.append(value instanceof Number ? value.toString() : "\"" + value + "\"");
        }
        return out.append('}').toString();
    }
}
