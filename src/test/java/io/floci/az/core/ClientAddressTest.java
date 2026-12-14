package io.floci.az.core;

import io.floci.az.core.tls.ProxyPeerAddresses;
import io.floci.az.core.tls.TlsProxyClients;
import io.vertx.core.http.HttpConnection;
import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SocketAddress;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ClientAddressTest {

    // Documentation addresses (RFC 5737).
    private static final SocketAddress PROXY_END = SocketAddress.inetSocketAddress(50123, "127.0.0.1");
    private static final SocketAddress BACKEND = SocketAddress.inetSocketAddress(4570, "127.0.0.1");
    private static final SocketAddress CLIENT = SocketAddress.inetSocketAddress(40000, "198.51.100.7");
    private static final SocketAddress FORWARDED = SocketAddress.inetSocketAddress(50123, "203.0.113.9");
    private static final TrustedProxies TRUSTS_CLIENT = TrustedProxies.of(Optional.of(List.of("198.51.100.7")));
    private static final TrustedProxies TRUSTS_OTHER = TrustedProxies.of(Optional.of(List.of("192.0.2.1")));

    private final ProxyPeerAddresses peers = new ProxyPeerAddresses();

    @Test
    void aRequestOnAConnectionTheTlsProxyDidNotMakeHasItsRemoteAddress() {
        assertEquals("203.0.113.9", host(request(FORWARDED), peers, TRUSTS_OTHER));
        assertEquals("127.0.0.1", host(request(PROXY_END), null, null));
        assertNull(host(null, peers, TRUSTS_OTHER));
    }

    @Test
    void aRequestThroughTheTlsProxyHasItsClientsAddress() {
        Runnable unregister = TlsProxyClients.register(peers, PROXY_END, BACKEND, CLIENT);
        try {
            assertEquals("198.51.100.7", host(request(PROXY_END), peers, TRUSTS_OTHER));
            assertEquals(CLIENT, ClientAddress.of(request(PROXY_END), peers, TRUSTS_OTHER), "with its port");
        } finally {
            unregister.run();
        }
        assertEquals("127.0.0.1", host(request(PROXY_END), peers, TRUSTS_OTHER));
    }

    @Test
    void aForwardedAddressCountsOnlyWhenTheTlsProxysClientIsTrusted() {
        Runnable unregister = TlsProxyClients.register(peers, PROXY_END, BACKEND, CLIENT);
        try {
            assertEquals("198.51.100.7", host(request(FORWARDED), peers, TRUSTS_OTHER));
            assertEquals("203.0.113.9", host(request(FORWARDED), peers, TRUSTS_CLIENT));
        } finally {
            unregister.run();
        }
    }

    private static String host(HttpServerRequest request, ProxyPeerAddresses peers, TrustedProxies trusted) {
        SocketAddress address = ClientAddress.of(request, peers, trusted);
        return address == null ? null : address.hostAddress();
    }

    /** A request on the connection from PROXY_END to BACKEND, with {@code remote} the address Quarkus gave it. */
    private static HttpServerRequest request(SocketAddress remote) {
        HttpConnection connection = mock(HttpConnection.class);
        when(connection.remoteAddress()).thenReturn(PROXY_END);
        when(connection.localAddress()).thenReturn(BACKEND);
        HttpServerRequest request = mock(HttpServerRequest.class);
        when(request.connection()).thenReturn(connection);
        when(request.remoteAddress()).thenReturn(remote);
        return request;
    }
}
