package io.floci.az.core;

import io.floci.az.core.tls.ProxyPeerAddresses;
import io.quarkus.arc.Arc;
import io.quarkus.arc.ArcContainer;
import io.quarkus.arc.InstanceHandle;
import io.vertx.core.http.HttpConnection;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SocketAddress;
import org.eclipse.microprofile.config.ConfigProvider;

/**
 * The address of the client that made a request: the peer of the connection it arrived on, or the address a proxy
 * trusted by Quarkus's {@code quarkus.http.proxy.*} settings forwards.
 *
 * <p>With TLS on, every connection reaches Quarkus from floci-az's TLS proxy on loopback; the peer is then the
 * client the proxy accepted ({@link ProxyPeerAddresses}). Quarkus checks a forwarding header against the loopback
 * peer it sees, so the address Quarkus took from one counts only when the TLS proxy's client is itself a proxy
 * {@link TrustedProxies trusted-proxies} names: any other client would choose its own address.
 */
public final class ClientAddress {

    private ClientAddress() {
    }

    /** The request's client address, or null when it has none. */
    public static SocketAddress of(HttpServerRequest request) {
        ProxyPeerAddresses peers = proxyPeerAddresses();
        return of(request, peers, peers == null ? null : TrustedProxies.of(ConfigProvider.getConfig()
                .getOptionalValues(TrustedProxies.SETTING, String.class)));
    }

    /**
     * As above, with {@code peers} the clients of the TLS proxy, or null for none, and {@code trusted} the proxies
     * whose forwarding headers count when one of them is such a client.
     */
    public static SocketAddress of(HttpServerRequest request, ProxyPeerAddresses peers, TrustedProxies trusted) {
        if (request == null) {
            return null;
        }
        SocketAddress remote = request.remoteAddress();
        HttpConnection connection = peers == null ? null : request.connection();
        SocketAddress client = connection == null ? null
                : peers.peerOf(connection.remoteAddress(), connection.localAddress());
        if (client == null) {
            return remote;
        }
        return forwarded(remote, connection.remoteAddress()) && trusted.trusts(client) ? remote : client;
    }

    /** Whether Quarkus gave the request an address other than its connection's peer, from a forwarding header. */
    private static boolean forwarded(SocketAddress remote, SocketAddress peer) {
        return remote != null && peer != null
                && (remote.port() != peer.port() || !String.valueOf(host(remote)).equals(host(peer)));
    }

    /**
     * The address {@code address} names: its IP address, or the host it was made from when it has none, as an
     * address Quarkus parsed from a forwarding header may not.
     */
    public static String host(SocketAddress address) {
        return address.hostAddress() != null ? address.hostAddress() : address.host();
    }

    /** The application's registry, or null off a running application (a plain unit test). */
    private static ProxyPeerAddresses proxyPeerAddresses() {
        ArcContainer container = Arc.container();
        if (container == null || !container.isRunning()) {
            return null;
        }
        // Not closed: the registry is application-scoped and shared, and closing its handle may destroy it.
        InstanceHandle<ProxyPeerAddresses> peers = container.instance(ProxyPeerAddresses.class);
        return peers.isAvailable() ? peers.get() : null;
    }
}
