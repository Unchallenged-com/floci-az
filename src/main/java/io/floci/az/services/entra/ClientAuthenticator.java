package io.floci.az.services.entra;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.services.entra.DirectoryReader.DirectoryApplication;
import io.floci.az.services.entra.DirectoryReader.DirectoryServicePrincipal;
import io.floci.az.services.entra.DirectoryReader.KeyCredential;
import io.floci.az.services.entra.DirectoryReader.PasswordCredential;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Checks a token request's client against the directory. Enforced only when
 * {@code entra.validate-client-credentials} is {@code true}; otherwise every client is accepted,
 * and the first unregistered {@code client_id} is logged once at WARN.
 *
 * <p>When enforced:
 * <ul>
 *   <li>no {@code client_id}: AADSTS900144</li>
 *   <li>a {@code client_id} not registered in the tenant's directory: AADSTS700016</li>
 *   <li>a {@code client_id} whose service principal is disabled ({@code accountEnabled: false}): AADSTS7000112</li>
 *   <li>a secret that matches none of the application's secrets, or one not yet valid: AADSTS7000215</li>
 *   <li>a secret that matches but is past its end date: AADSTS7000222</li>
 *   <li>a grant that needs a confidential client (client_credentials) with neither a secret nor
 *       an assertion: AADSTS7000218</li>
 *   <li>a {@code client_assertion} that is not a JWT, or has no expiry: AADSTS50027</li>
 *   <li>an assertion whose {@code x5t} or {@code x5t#S256} header names none of the application's certificates
 *       ({@code keyCredentials}), or that names none: AADSTS700027, the key not found</li>
 *   <li>an assertion signed by another key than the certificate's, or with a certificate outside its
 *       {@code startDateTime} and {@code endDateTime}, or whose {@code iss} is not the {@code client_id}, or whose
 *       {@code aud} is not this token endpoint: AADSTS700027</li>
 *   <li>an assertion outside its {@code nbf} and {@code exp}, five minutes of clock skew allowed: AADSTS700024</li>
 *   <li>an assertion whose {@code sub} is not its {@code iss}: AADSTS50048</li>
 * </ul>
 * The assertion is RFC 7523's JWT bearer client authentication, with the header and claims Entra's certificate
 * credentials document. Public-client grants without a secret only need a known {@code client_id}.
 */
@ApplicationScoped
public class ClientAuthenticator {

    private static final Logger LOG = Logger.getLogger(ClientAuthenticator.class);

    /** Why a client was rejected: the catalogue entry and its message arguments. */
    public record Rejection(AadstsError error, List<Object> args) {

        public Object[] argArray() {
            return args.toArray();
        }
    }

    /** The clock skew an assertion's {@code nbf} and {@code exp} are held to, as {@link TokenValidator} allows a bearer token. */
    private static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
    /** How AADSTS700024 writes its instants: {@code 2025-06-03T15:00:41.7986616Z}. */
    private static final DateTimeFormatter ASSERTION_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSSS'Z'").withZone(ZoneOffset.UTC);

    private final EmulatorConfig config;
    private final DirectoryReader directory;
    private final AtomicBoolean warnedUnregistered = new AtomicBoolean();

    @Inject
    public ClientAuthenticator(EmulatorConfig config, DirectoryReader directory) {
        this.config = config;
        this.directory = directory;
    }

    /** Whether client credentials are enforced ({@code entra.validate-client-credentials}). */
    public boolean enforced() {
        return config.services().entra().validateClientCredentials();
    }

    /**
     * Authenticates the client under the configured mode.
     *
     * @param needsCredential whether the grant requires a confidential client
     * @param audiences       the {@code aud} values a client assertion may name: this token endpoint's URLs
     * @return the rejection, or empty when the client is accepted
     */
    public Optional<Rejection> authenticate(ClientCredentials credentials, TenantRef tenant, boolean needsCredential,
                                            Set<String> audiences) {
        if (enforced()) {
            return check(credentials, tenant, needsCredential, audiences);
        }
        warnIfUnregistered(credentials, tenant);
        return Optional.empty();
    }

    /** The enforcing check, regardless of configuration. */
    Optional<Rejection> check(ClientCredentials credentials, TenantRef tenant, boolean needsCredential,
                              Set<String> audiences) {
        String clientId = credentials.clientId();
        if (clientId == null) {
            return reject(AadstsError.MISSING_REQUIRED_PARAMETER, "client_id");
        }
        Optional<DirectoryApplication> app = directory.applicationByAppId(tenant.directoryTenantId(), clientId);
        if (app.isEmpty()) {
            return reject(AadstsError.APPLICATION_NOT_FOUND, clientId, tenant.tenantId());
        }
        Optional<DirectoryServicePrincipal> principal =
                directory.servicePrincipalByAppId(tenant.directoryTenantId(), clientId);
        if (principal.isPresent() && !principal.get().accountEnabled()) {
            return reject(AadstsError.APPLICATION_DISABLED, clientId, principal.get().displayName());
        }
        String secret = credentials.clientSecret();
        if (secret != null) {
            Instant now = Instant.now();
            boolean expired = false;
            for (PasswordCredential credential : app.get().passwordCredentials()) {
                if (!credential.matches(secret)) {
                    continue;
                }
                if (credential.validAt(now)) {
                    return Optional.empty();
                }
                expired |= credential.expired(now);
            }
            return expired ? reject(AadstsError.EXPIRED_CLIENT_SECRET, clientId) : reject(AadstsError.INVALID_CLIENT_SECRET, clientId);
        }
        if (credentials.hasAssertion()) {
            return checkAssertion(credentials.assertion(), app.get(), audiences);
        }
        if (needsCredential) {
            return reject(AadstsError.MISSING_CLIENT_CREDENTIAL);
        }
        return Optional.empty();
    }

    private static Optional<Rejection> checkAssertion(String assertion, DirectoryApplication app, Set<String> audiences) {
        Optional<SignedJwt> parsed = SignedJwt.parse(assertion);
        if (parsed.isEmpty() || parsed.get().time("exp") == null) {
            return reject(AadstsError.MALFORMED_JWT);
        }
        SignedJwt jwt = parsed.get();
        Optional<String> thumbprint = jwt.thumbprint();
        Optional<KeyCredential> key = thumbprint.flatMap(t -> app.keyCredentials().stream()
                .filter(KeyCredential::verifies).filter(k -> k.hasThumbprint(t)).findFirst());
        if (key.isEmpty()) {
            String sent = thumbprint.map(t -> "Thumbprint of key used by client: '" + t + "', ").orElse("");
            return reject(AadstsError.CLIENT_ASSERTION_KEY_NOT_FOUND, sent, app.appId(), app.appId());
        }
        Instant now = Instant.now();
        if (!jwt.verifiedBy(key.get().certificate().getPublicKey()) || !key.get().validAt(now)
                || !app.appId().equalsIgnoreCase(jwt.claim("iss"))
                || audiences.stream().noneMatch(jwt::hasAudience)) {
            return reject(AadstsError.INVALID_CLIENT_ASSERTION);
        }
        Instant notBefore = jwt.time("nbf");
        Instant expires = jwt.time("exp");
        if (now.isAfter(expires.plus(CLOCK_SKEW)) || (notBefore != null && now.plus(CLOCK_SKEW).isBefore(notBefore))) {
            return reject(AadstsError.CLIENT_ASSERTION_OUTSIDE_TIME_RANGE, ASSERTION_TIME.format(now),
                    notBefore == null ? "" : ASSERTION_TIME.format(notBefore), ASSERTION_TIME.format(expires));
        }
        if (!jwt.claim("iss").equals(jwt.claim("sub"))) {
            return reject(AadstsError.CLIENT_ASSERTION_SUBJECT_MISMATCH);
        }
        return Optional.empty();
    }

    private void warnIfUnregistered(ClientCredentials credentials, TenantRef tenant) {
        String clientId = credentials.clientId();
        if (clientId == null || warnedUnregistered.get()
                || directory.applicationByAppId(tenant.directoryTenantId(), clientId).isPresent()) {
            return;
        }
        if (warnedUnregistered.compareAndSet(false, true)) {
            LOG.warnv("Entra: issuing a token to unregistered client_id {0}; client credentials are not checked "
                    + "(set floci-az.services.entra.validate-client-credentials=true to enforce them). "
                    + "Logged once.", clientId);
        }
    }

    private static Optional<Rejection> reject(AadstsError error, Object... args) {
        return Optional.of(new Rejection(error, List.of(args)));
    }
}
