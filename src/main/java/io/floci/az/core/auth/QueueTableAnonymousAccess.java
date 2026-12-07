package io.floci.az.core.auth;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.AuthType;
import io.floci.az.core.AzureRequest;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;

import java.util.Optional;

/**
 * With {@code parity-overrides.strict-anonymous-access}, the Queue and Table services' refusal of an anonymous request:
 * one with neither an {@code Authorization} header nor a SAS. Neither service has anonymous access: Authorize requests
 * to Azure Storage lists "Anonymous public read access" as "Not supported" for Azure Queues and Azure Tables, and
 * "Every request made against a secured resource in the Blob, File, Queue, or Table service must be authorized."
 *
 * <ul>
 *   <li>From the version that has it (2019-12-12 for Queue, 2020-12-06 for Table), the refusal is the
 *       {@link BearerChallenge}.</li>
 *   <li>Before that version, or without one, no source gives Azure's answer. floci-az answers
 *       {@code 403 AuthenticationFailed}, the common error that carries no challenge, as for a request whose
 *       credentials fail.</li>
 *   <li>A preflight ({@code OPTIONS}) request is left alone: Authorize with Microsoft Entra ID lists Preflight Queue
 *       Request and Preflight Table Request as "Anonymous".</li>
 * </ul>
 */
@ApplicationScoped
public class QueueTableAnonymousAccess {

    private static final Logger LOGGER = Logger.getLogger(QueueTableAnonymousAccess.class);

    private final EmulatorConfig config;

    @Inject
    public QueueTableAnonymousAccess(EmulatorConfig config) {
        this.config = config;
    }

    /** The refusal of {@code request}, in the XML of the Queue service or the OData of the Table service. */
    public Optional<Response> refusal(AzureRequest request) {
        if (!config.strictAnonymousAccess() || request.authContext() == null
                || request.authContext().type() != AuthType.ANONYMOUS || "OPTIONS".equalsIgnoreCase(request.method())) {
            return Optional.empty();
        }
        LOGGER.infov("Refused anonymous {0} {1} {2}: floci-az.parity-overrides.strict-anonymous-access is on",
                request.serviceType(), request.method(), request.resourcePath());
        String service = request.serviceType();
        if (BearerChallenge.answers(service, request.headers().getHeaderString("x-ms-version"))) {
            return Optional.of(BearerChallenge.response(service, config));
        }
        StorageAuthFailure failure = StorageAuthFailure.authenticationFailed(Optional.empty());
        return Optional.of("table".equals(service) ? failure.odata() : failure.xml());
    }
}
