package io.floci.az.services.queue;

import io.floci.az.core.AzureRequest;
import io.floci.az.services.storageaccounts.StorageDataRoles.Action;
import io.floci.az.services.storageaccounts.StorageDataRoles.Operation;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The RBAC actions of a Queue request, from Learn's "Authorize with Microsoft Entra ID" (Storage REST), "Permissions
 * for Queue service operations", as written there: Set Queue Service Properties takes {@code queueServices/read}.
 * An operation on the service is scoped to the account, any other to its queue. The preflight {@code OPTIONS} is
 * anonymous and not checked.
 */
final class QueueRoleActions {

    private static final String QUEUES = "queueServices/queues/";
    private static final String MESSAGES = QUEUES + "messages/";
    private static final Action PROCESS = Action.data(MESSAGES + "process/action");
    private static final Action DELETE = Action.data(MESSAGES + "delete");
    private static final Action READ = Action.data(MESSAGES + "read");

    private QueueRoleActions() {
    }

    /** What the request needs; empty for a request no role is checked for. */
    static Optional<Operation> of(AzureRequest request) {
        String method = request.method().toUpperCase(Locale.ROOT);
        if ("OPTIONS".equals(method)) {
            return Optional.empty();
        }
        String path = request.resourcePath() == null ? "" : request.resourcePath();
        while (path.startsWith("/")) {
            path = path.substring(1);
        }
        Map<String, String> query = request.queryParams();
        String comp = query.getOrDefault("comp", "");
        boolean read = "GET".equals(method) || "HEAD".equals(method);
        if (path.isEmpty()) {
            if ("list".equals(comp)) {
                return Optional.of(Operation.of("", Action.control(QUEUES + "read")));
            }
            return Optional.of(Operation.of("", Action.control("queueServices/read")));
        }
        String[] parts = path.split("/");
        String scope = "/queueServices/default/queues/" + parts[0];
        if (parts.length == 1) {
            if ("acl".equals(comp)) {
                return Optional.of(Operation.of(scope, Action.control(QUEUES + (read ? "getAcl/action"
                        : "setAcl/action"))));
            }
            if ("DELETE".equals(method)) {
                return Optional.of(Operation.of(scope, Action.control(QUEUES + "delete")));
            }
            return Optional.of(Operation.of(scope, Action.control(QUEUES + (read ? "read" : "write"))));
        }
        return Optional.of(switch (method) {
            case "POST" -> Operation.either(scope, Action.data(MESSAGES + "add/action"),
                    Action.data(MESSAGES + "write"));
            case "PUT" -> Operation.of(scope, Action.data(MESSAGES + "write"));
            case "DELETE" -> parts.length > 2 ? Operation.either(scope, PROCESS, DELETE) : Operation.of(scope, DELETE);
            default -> "true".equals(query.get("peekonly")) ? Operation.of(scope, READ)
                    : new Operation(scope, List.of(List.of(PROCESS), List.of(DELETE, READ)));
        });
    }
}
