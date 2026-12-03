/*
 * Copyright 2026 Signal Messenger, LLC
 * SPDX-License-Identifier: AGPL-3.0-only
 */

package org.whispersystems.textsecuregcm.configuration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.InetSocketAddress;
import java.util.List;
import java.util.function.Predicate;
import java.net.SocketAddress;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class GrpcConfigurationTest {

  private static GrpcConfiguration configuration(final List<String> trustedProxyCidrs) {
    return new GrpcConfiguration(null, 50051, null, 8080, null, false, null, trustedProxyCidrs);
  }

  @Test
  void noTrustedProxiesByDefault() {
    final Predicate<SocketAddress> trusted = configuration(null).trustedProxyPredicate();
    assertEquals(false, trusted.test(new InetSocketAddress("127.0.0.1", 1234)));
    assertEquals(false, trusted.test(new InetSocketAddress("10.0.0.1", 1234)));
  }

  @ParameterizedTest
  @CsvSource({
      "10.0.0.0/16, 10.0.255.255, true",
      "10.0.0.0/16, 10.1.0.0, false",
      "10.0.0.0/8, 10.200.3.4, true",
      "192.168.1.0/25, 192.168.1.127, true",
      "192.168.1.0/25, 192.168.1.128, false",
      "203.0.113.7, 203.0.113.7, true",
      "203.0.113.7, 203.0.113.8, false",
      "0.0.0.0/0, 198.51.100.1, true",
      "fd00::/8, fd12:3456::1, true",
      "fd00::/8, fe80::1, false"
  })
  void trustedProxyMatching(final String cidr, final String peer, final boolean expectTrusted) {
    final Predicate<SocketAddress> trusted = configuration(List.of(cidr)).trustedProxyPredicate();
    assertEquals(expectTrusted, trusted.test(new InetSocketAddress(peer, 1234)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"not-an-address", "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0/abc", "fd00::/129"})
  void invalidCidrRejectedAtStartup(final String cidr) {
    assertThrows(IllegalArgumentException.class, () -> configuration(List.of(cidr)));
  }
}
