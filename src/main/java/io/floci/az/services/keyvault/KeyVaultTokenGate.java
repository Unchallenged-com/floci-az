package io.floci.az.services.keyvault;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.RequestUrls;
import io.floci.az.core.auth.BearerClaims;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.cloud.CloudProfile;
import io.floci.az.core.cloud.CloudSuffix;
import io.floci.az.services.entra.TokenValidator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * {@code parity-overrides.strict-tokens} for the Key Vault and Managed HSM data planes: the request's Bearer token must
 * be one this emulator's Entra issued for the vault's resource ({@code https://vault.azure.net}, or
 * {@code https://managedhsm.azure.net} for a Managed HSM, in the request's cloud) and the vault's own tenant.
 *
 * <p>Learn's "Authentication, requests, and responses" page: "When an access token is not supplied, or when the
 * service does not accept a token, an HTTP 401 error is returned to the client and includes the WWW-Authenticate
 * header". The body's code {@code Unauthorized} and the {@code AKV10000} message are those of a recorded Azure 401;
 * the {@code AKV10032} message is the one the Azure SDKs' Key Vault troubleshooting guide quotes for a token of another
 * tenant. The other messages are the emulator's.
 */
@ApplicationScoped
public class KeyVaultTokenGate {

    private static final Logger LOG = Logger.getLogger(KeyVaultTokenGate.class);
    private static final String BEARER = "Bearer ";
    static final String MISSING_TOKEN = "AKV10000: Request is missing a Bearer, PoP, or MTLS_POP token.";

    private final TokenValidator validator;
    private final EmulatorConfig config;

    @Inject
    public KeyVaultTokenGate(TokenValidator validator, EmulatorConfig config) {
        this.validator = validator;
        this.config = config;
    }

    /**
     * The refusal for a request, or empty when it may go on. A request without an {@code Authorization} header is
     * always refused with the challenge, which is how the SDKs learn the authority to request their token from; a
     * header is checked only under {@code strict-tokens}.
     *
     * @param tenant    the vault's tenant, which its challenge names and the token must belong to
     * @param challenge the {@code WWW-Authenticate} value of the vault's challenge
     */
    public Optional<Response> refusal(AzureRequest request, boolean hsm, String tenant, String challenge) {
        String authorization = request.headers().getHeaderString("Authorization");
        if (authorization == null || authorization.isEmpty()) {
            // Only a vault's answer is recorded with a body; a Managed HSM keeps the challenge alone.
            return Optional.of(hsm ? Response.status(401).header("WWW-Authenticate", challenge).build()
                    : unauthorized(MISSING_TOKEN, challenge));
        }
        if (!config.strictTokens()) {
            return Optional.empty();
        }
        if (!authorization.regionMatches(true, 0, BEARER, 0, BEARER.length())) {
            return refuse(request, MISSING_TOKEN, challenge);
        }
        Set<String> audiences = audiences(cloud(request), hsm);
        Optional<TokenValidator.Rejection> rejection = validator.validate(authorization, audiences::contains);
        if (rejection.isPresent()) {
            return refuse(request, rejection.get().message(), challenge);
        }
        String tokenTenant = BearerClaims.parse(authorization).claims().get("tid");
        if (!tenant.equalsIgnoreCase(tokenTenant)) {
            String authority = RequestUrls.resolveBaseUrl(request, config) + "/" + tenant;
            return refuse(request, "AKV10032: Invalid issuer. Expected one of " + authority + "/, " + authority
                    + "/v2.0, found " + BearerClaims.parse(authorization).claims().get("iss") + ".", challenge);
        }
        return Optional.empty();
    }

    /**
     * The token audiences of a vault (or Managed HSM) in {@code cloud}, each with or without a trailing slash; none
     * when the cloud leaves the suffix unsettled.
     */
    private static Set<String> audiences(CloudProfile cloud, boolean hsm) {
        return cloud.suffix(hsm ? CloudSuffix.MHSM : CloudSuffix.KEYVAULT)
                .map(suffix -> Set.of("https://" + suffix, "https://" + suffix + "/"))
                .orElse(Set.of());
    }

    private CloudProfile cloud(AzureRequest request) {
        return request.scope() == null ? CloudCatalog.forNameOrPublic(config.cloud().defaultCloud())
                : request.scope().cloud();
    }

    private static Optional<Response> refuse(AzureRequest request, String message, String challenge) {
        // The body reads as Azure's; the log is where the emulator says which switch refused it.
        LOG.infov("Refused {0} {1}: {2} (floci-az.parity-overrides.strict-tokens is on)", request.method(),
                request.resourcePath(), message);
        return Optional.of(unauthorized(message, challenge));
    }

    private static Response unauthorized(String message, String challenge) {
        return Response.status(401)
                .header("WWW-Authenticate", challenge)
                .type(MediaType.APPLICATION_JSON)
                .entity(Map.of("error", Map.of("code", "Unauthorized", "message", message)))
                .build();
    }
}
