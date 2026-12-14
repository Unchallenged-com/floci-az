package io.floci.az.core;

import io.vertx.core.net.SocketAddress;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TrustedProxiesTest {

    @Test
    void withoutTheSettingEveryProxyIsTrusted() {
        assertTrue(TrustedProxies.of(Optional.empty()).trusts(SocketAddress.inetSocketAddress(40000, "198.51.100.7")));
    }

    @ParameterizedTest(name = "{0} trusts {1}:{2}: {3}")
    @CsvSource({
            "10.0.0.5, 10.0.0.5, 40000, true",
            "10.0.0.5, 10.0.0.6, 40000, false",
            "10.0.0.5:8080, 10.0.0.5, 8080, true",
            "10.0.0.5:8080, 10.0.0.5, 40000, false",
            "10.0.0.0/8, 10.200.3.4, 40000, true",
            "10.0.0.0/8, 11.0.0.1, 40000, false",
            "192.168.1.0/25, 192.168.1.127, 40000, true",
            "192.168.1.0/25, 192.168.1.128, 40000, false",
            "'[2001:db8::1]', 2001:db8::1, 40000, true",
            "'[2001:db8::1]:8080', 2001:db8::1, 8080, true",
            "'[2001:db8::1]:8080', 2001:db8::1, 8081, false",
            "2001:db8::1, 2001:db8::1, 40000, true",
            "2001:db8::/32, 2001:db8:ffff::1, 40000, true",
            "2001:db8::/32, 10.0.0.5, 40000, false",
            "10.0.0.0/8, ::ffff:a00:5, 40000, true",
            "proxy.example, 10.0.0.5, 40000, false",
            "10.0.0.0/x, 10.0.0.5, 40000, false",
    })
    void anEntryTrustsTheAddressesItNames(String entry, String host, int port, boolean trusted) {
        assertEquals(trusted, TrustedProxies.of(Optional.of(List.of(entry)))
                .trusts(SocketAddress.inetSocketAddress(port, host)));
    }

    @Test
    void anyEntryOfTheListTrusts() {
        TrustedProxies trusted = TrustedProxies.of(Optional.of(List.of("127.0.0.1", " 10.0.0.5 ")));

        assertTrue(trusted.trusts(SocketAddress.inetSocketAddress(40000, "10.0.0.5")));
        assertFalse(trusted.trusts(SocketAddress.inetSocketAddress(40000, "10.0.0.6")));
        assertFalse(trusted.trusts(null));
    }
}
