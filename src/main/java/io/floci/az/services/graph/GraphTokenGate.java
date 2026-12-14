package io.floci.az.services.graph;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AzureRequest;
import io.floci.az.core.JacksonConfig;
import io.floci.az.core.RequestUrls;
import io.floci.az.core.cloud.CloudCatalog;
import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.services.entra.TenantResolver;
import io.floci.az.services.entra.TokenValidator;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * {@code parity-overrides.strict-tokens} for Microsoft Graph: a request must carry a Bearer token this emulator's
 * Entra issued for Graph, checked as {@link TokenValidator} checks an ARM token. A refusal is {@code 401} with Graph's
 * error object and the code {@code InvalidAuthenticationToken}.
 *
 * <p>Graph's audiences are the Graph endpoint of the directory's cloud ({@code https://graph.microsoft.com}), Graph's
 * application id (Learn's access token reference: in v1.0 tokens {@code aud} "can be the client ID or the resource
 * URI used in the request"), and the emulator's own base URL, which its cloud metadata advertises as
 * {@code microsoftGraphResourceId}. Each is accepted with or without a trailing slash. As for ARM, the base URL
 * follows the caller's {@code Host}, so it does not count when that host is a real Azure or Microsoft one: otherwise
 * an ARM token plus {@code Host: management.azure.com} would pass as Graph.
 *
 * <p>The message of a request without a token is the one Microsoft Graph's SDKs carry in their test fixtures; the
 * others are the emulator's, as Graph's documentation tells clients not to depend on a message.
 */
@ApplicationScoped
public class GraphTokenGate {

    /** Microsoft Graph's application id, the {@code aud} of a v1.0 token requested by client id. */
    static final String GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000";

    private static final Logger LOG = Logger.getLogger(GraphTokenGate.class);

    private final TokenValidator validator;
    private final EmulatorConfig config;
    private final TenantResolver tenants;
    private final AzureDirectory directory;
    private final GraphResponses responses = new GraphResponses(JacksonConfig.jsonMapper());

    @Inject
    public GraphTokenGate(TokenValidator validator, EmulatorConfig config, TenantResolver tenants,
                          AzureDirectory directory) {
        this.validator = validator;
        this.config = config;
        this.tenants = tenants;
        this.directory = directory;
    }

    /** The refusal for {@code request}, or empty when it may go on. */
    public Optional<Response> refusal(AzureRequest request) {
        if (!config.strictTokens()) {
            return Optional.empty();
        }
        String authorization = request.headers() == null ? null
                : request.headers().getHeaderString(HttpHeaders.AUTHORIZATION);
        List<String> audiences = audiences(request);
        Optional<TokenValidator.Rejection> rejection = validator.validate(authorization,
                audience -> audiences.stream().anyMatch(withoutTrailingSlash(audience)::equalsIgnoreCase));
        if (rejection.isEmpty()) {
            return Optional.empty();
        }
        // The body reads as Graph's; the log is where the emulator says which switch refused it.
        LOG.infov("Refused {0} {1}: {2} (floci-az.parity-overrides.strict-tokens is on)", request.method(),
                request.resourcePath(), rejection.get().message());
        String message = rejection.get().reason() == TokenValidator.Reason.MISSING ? "Access token is empty."
                : rejection.get().message();
        return Optional.of(responses.error(401, "InvalidAuthenticationToken", message));
    }

    private List<String> audiences(AzureRequest request) {
        List<String> audiences = new ArrayList<>();
        audiences.add(withoutTrailingSlash(directory.cloudOfTenant(tenants.defaultTenant().directoryTenantId())
                .endpoints().microsoftGraph()));
        audiences.add(GRAPH_APP_ID);
        if (!CloudCatalog.isAzureHost(RequestUrls.resolveAuthority(request))) {
            audiences.add(withoutTrailingSlash(RequestUrls.resolveBaseUrl(request, config)));
        }
        return audiences;
    }

    private static String withoutTrailingSlash(String value) {
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }
}
