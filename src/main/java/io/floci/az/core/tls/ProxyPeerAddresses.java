package io.floci.az.core.tls;

import io.vertx.core.net.SocketAddress;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * The clients of the connections floci-az's TLS proxy relays to Quarkus, each under the socket addresses of the
 * proxy's own connection to Quarkus. Only the proxy registers; request headers are never a source of these addresses.
 */
@ApplicationScoped
public class ProxyPeerAddresses {

    private final ConcurrentMap<Connection, Peer> peers = new ConcurrentHashMap<>();

    /**
     * Registers {@code original}, the client the proxy accepted, for its connection from {@code client} to
     * {@code server}, and returns what removes this registration only.
     */
    Runnable register(SocketAddress client, SocketAddress server, SocketAddress original) {
        Connection connection = key(client, server);
        Peer peer = new Peer(original);
        peers.put(connection, peer);
        return () -> peers.remove(connection, peer);
    }

    /**
     * The client the proxy accepted for the connection whose remote and local socket addresses Quarkus sees, or
     * null when the proxy did not make that connection or either address is missing. Callers pass the connection's
     * own transport addresses, never addresses taken from forwarding headers.
     */
    public SocketAddress peerOf(SocketAddress remote, SocketAddress local) {
        if (remote == null || local == null) {
            return null;
        }
        Peer peer = peers.get(key(remote, local));
        return peer == null ? null : peer.address;
    }

    private static Connection key(SocketAddress client, SocketAddress server) {
        return new Connection(client.host(), client.port(), server.host(), server.port());
    }

    private record Connection(String clientHost, int clientPort, String serverHost, int serverPort) {}

    // Compared by identity, so that removing a closed connection's entry leaves a newer one on the same tuple.
    private static final class Peer {
        private final SocketAddress address;

        private Peer(SocketAddress address) {
            this.address = address;
        }
    }
}
