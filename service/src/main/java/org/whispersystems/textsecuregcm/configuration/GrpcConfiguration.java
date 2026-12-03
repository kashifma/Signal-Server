/*
 * Copyright 2025 Signal Messenger, LLC
 * SPDX-License-Identifier: AGPL-3.0-only
 */
package org.whispersystems.textsecuregcm.configuration;

import io.netty.handler.ssl.SslProvider;
import jakarta.validation.constraints.NotNull;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.function.Predicate;

/// Configuration for the gRPC Server
///
/// @param bindAddress      The host to bind the omnibus server to
/// @param port             The port to bind the omnibus server to
/// @param websocketAddress The address of a listening websocket server for handling legacy requests
/// @param websocketPort    The port of a listening websocket server for handling legacy requests
/// @param idleTimeout      The duration after which a connection the client has not written to may be disconnected.
///                         Clients are expected to send some periodic write traffic (application-level or h2-level
///                         pings) to keep otherwise idle connections open
/// @param h2c              If true, listen for plaintext h2c with prior-knowledge
/// @param sslProvider      The TLS implementation used to terminate TLS. Defaults to `OPENSSL`.
/// @param trustedProxyCidrs Addresses (CIDR blocks such as `10.0.0.0/16`, or single IP addresses) of load balancers
///                         that may prefix connections with a PROXY protocol header stating the client's real address.
///                         A PROXY header from any other peer is not accepted, because it would let that peer claim
///                         any client address and evade per-IP rate limits. Defaults to none.
public record GrpcConfiguration(
    @NotNull String bindAddress,
    @NotNull Integer port,
    @NotNull String websocketAddress,
    @NotNull Integer websocketPort,
    @NotNull Duration idleTimeout,
    boolean h2c,
    @NotNull SslProvider sslProvider,
    @NotNull List<String> trustedProxyCidrs) {

  public GrpcConfiguration {
    if (bindAddress == null || bindAddress.isEmpty()) {
      bindAddress = "localhost";
    }
    if (websocketAddress == null || websocketAddress.isEmpty()) {
      websocketAddress = "localhost";
    }
    if (idleTimeout == null) {
      idleTimeout = Duration.ofSeconds(60);
    }
    if (sslProvider == null) {
      sslProvider = SslProvider.OPENSSL;
    }
    if (trustedProxyCidrs == null) {
      trustedProxyCidrs = List.of();
    }
    // Fail at startup on malformed entries rather than silently trusting nothing (or everything)
    trustedProxyCidrs.forEach(GrpcConfiguration::parseCidr);
  }

  /// @return a predicate that is true only for peers within one of the configured trusted proxy CIDR blocks
  public Predicate<SocketAddress> trustedProxyPredicate() {
    final List<Predicate<InetAddress>> matchers = trustedProxyCidrs.stream()
        .map(GrpcConfiguration::parseCidr)
        .toList();

    return socketAddress -> socketAddress instanceof InetSocketAddress inetSocketAddress
        && inetSocketAddress.getAddress() != null
        && matchers.stream().anyMatch(matcher -> matcher.test(inetSocketAddress.getAddress()));
  }

  static Predicate<InetAddress> parseCidr(final String cidr) {
    final String[] parts = cidr.trim().split("/", 2);
    final InetAddress network;
    try {
      network = InetAddress.ofLiteral(parts[0]);
    } catch (final IllegalArgumentException e) {
      throw new IllegalArgumentException("Invalid trusted proxy address: " + cidr, e);
    }
    final byte[] networkBytes = network.getAddress();
    final int maxPrefix = networkBytes.length * 8;
    final int prefix;
    try {
      prefix = parts.length == 2 ? Integer.parseInt(parts[1]) : maxPrefix;
    } catch (final NumberFormatException e) {
      throw new IllegalArgumentException("Invalid trusted proxy prefix length: " + cidr, e);
    }
    if (prefix < 0 || prefix > maxPrefix) {
      throw new IllegalArgumentException("Invalid trusted proxy prefix length: " + cidr);
    }

    return address -> {
      final byte[] addressBytes = address.getAddress();
      if (addressBytes.length != networkBytes.length) {
        return false;
      }
      final int fullBytes = prefix / 8;
      for (int i = 0; i < fullBytes; i++) {
        if (addressBytes[i] != networkBytes[i]) {
          return false;
        }
      }
      final int remainingBits = prefix % 8;
      if (remainingBits == 0) {
        return true;
      }
      final int mask = (0xFF << (8 - remainingBits)) & 0xFF;
      return (addressBytes[fullBytes] & mask) == (networkBytes[fullBytes] & mask);
    };
  }
}
