package io.floci.az.core.tls;

import io.floci.az.config.EmulatorConfig;
import io.vertx.core.Vertx;
import io.vertx.core.net.NetClient;
import io.vertx.core.net.NetClientOptions;
import io.vertx.core.net.NetServer;
import io.vertx.core.net.NetSocket;
import io.vertx.core.net.SocketAddress;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.TimeUnit;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Clients of floci-az's TLS proxy at an address of the test's choosing, for tests outside this package: a
 * {@link TlsProxyServer} in front of a backend, and a relay whose connections to it come from a given loopback
 * address, as a client on another host would.
 */
public final class TlsProxyClients {

    private TlsProxyClients() {
    }

    /** Whether a socket can be bound to {@code address} here (loopback has no 127.0.0.2 on macOS). */
    public static boolean canBind(String address) {
        try (Socket socket = new Socket()) {
            socket.bind(new InetSocketAddress(InetAddress.getByName(address), 0));
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    /**
     * Registers {@code client} as the proxy does when it relays a client's connection from {@code proxyEnd} to
     * {@code backend}; returns what removes the registration.
     */
    public static Runnable register(ProxyPeerAddresses peers, SocketAddress proxyEnd, SocketAddress backend,
                                    SocketAddress client) {
        return peers.register(proxyEnd, backend, client);
    }

    /** Starts a TLS proxy on a free port that relays HTTP and HTTPS to {@code backendPort}; returns its port. */
    public static Proxy proxy(Vertx vertx, ProxyPeerAddresses peers, int backendPort) throws IOException {
        int port = freePort();
        EmulatorConfig config = mock(EmulatorConfig.class);
        EmulatorConfig.TlsConfig tls = mock(EmulatorConfig.TlsConfig.class);
        when(config.port()).thenReturn(port);
        when(config.tls()).thenReturn(tls);
        when(tls.enabled()).thenReturn(true);
        when(tls.httpsPort()).thenReturn(0);
        TlsProxyServer server = new TlsProxyServer(vertx, config, backendPort, backendPort, null, peers);
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (true) {
            try (Socket probe = new Socket("127.0.0.1", port)) {
                return new Proxy(server, port);
            } catch (IOException e) {
                if (System.nanoTime() > deadline) {
                    server.stop();
                    throw new IOException("the TLS proxy did not bind port " + port, e);
                }
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                server.stop();
                throw new IOException("interrupted", e);
            }
        }
    }

    /**
     * Starts a relay on a free loopback port whose connections reach {@code targetPort} on 127.0.0.1 from
     * {@code source}.
     */
    public static Relay relay(Vertx vertx, String source, int targetPort) throws Exception {
        NetClient client = vertx.createNetClient(new NetClientOptions().setLocalAddress(source));
        NetServer server = vertx.createNetServer().connectHandler(front -> {
            front.pause();
            client.connect(targetPort, "127.0.0.1").onComplete(ar -> {
                if (ar.failed()) {
                    front.close();
                    return;
                }
                NetSocket back = ar.result();
                front.pipeTo(back);
                back.pipeTo(front);
            });
        });
        server.listen(0, "127.0.0.1").toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        return new Relay(server, client);
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** A running TLS proxy and its port; closing it stops the proxy. */
    public record Proxy(TlsProxyServer server, int port) implements AutoCloseable {
        @Override
        public void close() {
            server.stop();
        }
    }

    /** A running relay; closing it stops it. */
    public record Relay(NetServer server, NetClient client) implements AutoCloseable {

        public int port() {
            return server.actualPort();
        }

        @Override
        public void close() throws Exception {
            server.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
            client.close().toCompletionStage().toCompletableFuture().get(10, TimeUnit.SECONDS);
        }
    }
}
