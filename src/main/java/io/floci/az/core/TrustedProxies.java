package io.floci.az.core;

import io.vertx.core.net.SocketAddress;

import java.net.InetAddress;
import java.util.List;
import java.util.Optional;

/**
 * The proxies {@code quarkus.http.proxy.trusted-proxies} names, matched against the client of floci-az's TLS proxy,
 * which Quarkus cannot see: an IP address, an address and port ({@code 10.0.0.5:8080}, {@code [::1]:8080}), or a
 * CIDR range, as Quarkus reads them. A host name is not resolved, so it trusts no client of the TLS proxy. With
 * the setting absent, Quarkus trusts every proxy, and so does this.
 */
public final class TrustedProxies {

    /** The setting's name. */
    public static final String SETTING = "quarkus.http.proxy.trusted-proxies";

    private final List<Entry> entries;

    private TrustedProxies(List<Entry> entries) {
        this.entries = entries;
    }

    /** The proxies {@code setting}, the setting's values when it is set, names. */
    public static TrustedProxies of(Optional<List<String>> setting) {
        return new TrustedProxies(setting.map(values -> values.stream().map(String::strip)
                .filter(value -> !value.isEmpty()).map(TrustedProxies::entry).toList()).orElse(null));
    }

    /** Whether {@code peer} is a proxy the setting trusts. */
    public boolean trusts(SocketAddress peer) {
        if (entries == null) {
            return true;
        }
        InetAddress address = literal(peer == null ? null : ClientAddress.host(peer));
        return address != null && entries.stream().anyMatch(entry -> entry.matches(address, peer.port()));
    }

    private static Entry entry(String value) {
        int slash = value.indexOf('/');
        if (slash >= 0) {
            InetAddress network = literal(value.substring(0, slash));
            try {
                return new Entry(network, Integer.parseInt(value.substring(slash + 1)), 0);
            } catch (NumberFormatException e) {
                return new Entry(null, 0, 0);
            }
        }
        String host = value;
        int port = 0;
        if (value.startsWith("[")) {
            int end = value.indexOf(']');
            host = end < 0 ? value : value.substring(1, end);
            if (end >= 0 && value.startsWith(":", end + 1)) {
                port = port(value.substring(end + 2));
            }
        } else if (value.indexOf(':') >= 0 && value.indexOf(':') == value.lastIndexOf(':')) {
            host = value.substring(0, value.indexOf(':'));
            port = port(value.substring(value.indexOf(':') + 1));
        }
        InetAddress address = literal(host);
        return new Entry(address, address == null ? 0 : address.getAddress().length * 8, port);
    }

    private static int port(String value) {
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** The address {@code value} spells out, or null for a host name or nothing: never a DNS lookup. */
    private static InetAddress literal(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        try {
            return InetAddress.ofLiteral(value);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** A network of {@code prefix} bits, and the one port it is trusted from, or 0 for any. */
    private record Entry(InetAddress network, int prefix, int port) {

        boolean matches(InetAddress address, int peerPort) {
            if (network == null || port < 0 || (port != 0 && port != peerPort)) {
                return false;
            }
            byte[] a = network.getAddress();
            byte[] b = address.getAddress();
            if (a.length != b.length || prefix < 0 || prefix > a.length * 8) {
                return false;
            }
            for (int bit = 0; bit < prefix; bit++) {
                int mask = 0x80 >> (bit % 8);
                if ((a[bit / 8] & mask) != (b[bit / 8] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }
}
