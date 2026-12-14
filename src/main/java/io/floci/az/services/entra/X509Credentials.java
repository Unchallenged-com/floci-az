package io.floci.az.services.entra;

import javax.security.auth.x500.X500Principal;
import java.io.ByteArrayInputStream;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;

/**
 * The certificate of an application's {@code keyCredential}: its {@code key} (the DER certificate in base64)
 * read, and what Graph derives from it.
 */
public final class X509Credentials {

    /**
     * Keywords Graph writes a subject with where they differ from RFC 1779's: {@code S} for the state and
     * {@code E} for the e-mail address, as in {@code "O=Internet Widgits Pty Ltd, S=Some-State, C=AU"}.
     */
    private static final Map<String, String> SUBJECT_KEYWORDS = Map.of("2.5.4.8", "S", "1.2.840.113549.1.9.1", "E");

    private X509Credentials() {
    }

    /** The certificate a {@code key} holds, or empty when it is not a base64 DER X.509 certificate. */
    public static Optional<X509Certificate> certificate(String key) {
        if (key == null || key.isBlank()) {
            return Optional.empty();
        }
        try {
            byte[] der = Base64.getMimeDecoder().decode(key);
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            return Optional.of((X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der)));
        } catch (IllegalArgumentException | GeneralSecurityException | ClassCastException e) {
            return Optional.empty();
        }
    }

    /** The SHA-1 thumbprint in upper-case hex: what Graph sets {@code customKeyIdentifier} to and Entra's {@code x5t} names. */
    public static String sha1Thumbprint(X509Certificate certificate) {
        return digest("SHA-1", certificate);
    }

    /** The SHA-256 thumbprint in upper-case hex, which {@code x5t#S256} names. */
    public static String sha256Thumbprint(X509Certificate certificate) {
        return digest("SHA-256", certificate);
    }

    /** The subject as Graph gives it to a {@code keyCredential} sent without a {@code displayName}. */
    public static String subject(X509Certificate certificate) {
        return certificate.getSubjectX500Principal().getName(X500Principal.RFC1779, SUBJECT_KEYWORDS);
    }

    private static String digest(String algorithm, X509Certificate certificate) {
        try {
            byte[] hash = MessageDigest.getInstance(algorithm).digest(certificate.getEncoded());
            return HexFormat.of().withUpperCase().formatHex(hash);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(algorithm + " is unavailable", e);
        }
    }
}
