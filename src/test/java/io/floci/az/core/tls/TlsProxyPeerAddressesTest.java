package io.floci.az.core.tls;

import io.floci.az.core.ClientAddress;
import io.floci.az.core.TrustedProxies;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.SocketAddress;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/** The TLS proxy records each client it relays, for as long as it relays it. */
@Timeout(30)
class TlsProxyPeerAddressesTest {

    private final ProxyPeerAddresses peers = new ProxyPeerAddresses();
    private final BlockingQueue<Received> received = new LinkedBlockingQueue<>();
    private Vertx vertx;
    private TlsProxyClients.Proxy proxy;

    private record Received(NetSocket socket, SocketAddress peer) {}

    @BeforeEach
    void setUp() {
        vertx = Vertx.vertx();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (proxy != null) {
            proxy.close();
        }
        vertx.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
    }

    @ParameterizedTest
    @ValueSource(strings = {"client", "backend"})
    void theClientIsKnownFromItsFirstByteUntilTheConnectionCloses(String closingSide) throws Exception {
        NetServer backend = vertx.createNetServer().connectHandler(socket -> socket.handler(bytes ->
                received.add(new Received(socket, peers.peerOf(socket.remoteAddress(), socket.localAddress())))));
        backend.listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        proxy = TlsProxyClients.proxy(vertx, peers, backend.actualPort());

        try (Socket client = new Socket("127.0.0.1", proxy.port())) {
            client.getOutputStream().write('G');
            Received first = received.poll(10, TimeUnit.SECONDS);
            assertNotNull(first, "the backend must receive the client's bytes");
            assertEquals(SocketAddress.inetSocketAddress(client.getLocalPort(), "127.0.0.1"), first.peer());
            SocketAddress remote = first.socket().remoteAddress();
            SocketAddress local = first.socket().localAddress();
            if (closingSide.equals("client")) {
                client.close();
            } else {
                first.socket().close();
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (peers.peerOf(remote, local) != null && System.nanoTime() < deadline) {
                Thread.sleep(20);
            }
            assertNull(peers.peerOf(remote, local), "the registration must end with the connection");
        }
    }

    /**
     * A request through the proxy has the address of the proxy's client, not the proxy's loopback end, nor what its
     * {@code X-Forwarded-For} claims while that client is no trusted proxy.
     */
    @Test
    void aRequestThroughTheProxyHasTheAddressOfItsClient() throws Exception {
        assumeTrue(TlsProxyClients.canBind("127.0.0.2"), "loopback has no 127.0.0.2 here");
        TrustedProxies trusted = TrustedProxies.of(Optional.of(List.of("127.0.0.1")));
        HttpServer http = vertx.createHttpServer().requestHandler(request ->
                request.response().end(ClientAddress.of(request, peers, trusted).hostAddress()));
        http.listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        proxy = TlsProxyClients.proxy(vertx, peers, http.actualPort());

        try (Socket client = new Socket()) {
            client.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.2"), 0));
            client.connect(new InetSocketAddress("127.0.0.1", proxy.port()), 10000);
            client.setSoTimeout(10000);
            client.getOutputStream().write(("GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 203.0.113.9\r\n"
                    + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            String response = new String(client.getInputStream().readAllBytes(), StandardCharsets.US_ASCII);
            assertEquals("127.0.0.2", response.substring(response.indexOf("\r\n\r\n") + 4), response);
        } finally {
            http.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        }
    }
}
