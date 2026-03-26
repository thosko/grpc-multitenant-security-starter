package se.ts.security;

import java.util.Set;

/**
 * Immutable value object representing validated and domain-filtered claims
 * extracted from a bearer token.
 *
 * <p>The {@code permissions} set is already reduced to the domains this service
 * is configured for (via {@code grpc.security.domains}). Downstream code —
 * service methods, {@code @PreAuthorize} annotations — operates on flat permission
 * strings and is never aware of domains or token format.</p>
 *
 * <p>Permission strings map directly to Spring Security {@code GrantedAuthority} names,
 * so {@code @PreAuthorize("hasAuthority('INVOICE_READ')")} works without any adapter.</p>
 *
 * @param subject     the authenticated user identifier (Keycloak subject UUID in production)
 * @param tenantId    the tenant the user belongs to
 * @param permissions the flat set of permission strings for the configured domain(s)
 */
public record TokenClaims(String subject, String tenantId, Set<String> permissions) {
}
