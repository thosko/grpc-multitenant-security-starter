package se.ts.security;

import java.util.Set;

/**
 * Immutable value object representing validated and domain-filtered claims
 * extracted from a bearer token.
 *
 * <p>Both {@code roles} and {@code permissions} are already reduced to the domains
 * this service is configured for (via {@code grpc.security.domains}). Downstream code —
 * service methods, {@code @PreAuthorize} annotations — operates on flat strings and
 * is never aware of domains or token format.</p>
 *
 * <p>Roles are registered in Spring Security as {@code ROLE_X} authorities, so
 * {@code @PreAuthorize("hasRole('MANAGER')")} works. Permission strings are registered
 * as-is, so {@code @PreAuthorize("hasAuthority('INVOICE_READ_ALL')")} works without
 * any adapter.</p>
 *
 * @param subject     the authenticated user identifier (Keycloak subject UUID in production)
 * @param tenantId    the tenant the user belongs to
 * @param roles       the flat set of role names for the configured domain(s)
 * @param permissions the flat set of permission strings for the configured domain(s)
 */
public record TokenClaims(String subject, String tenantId, Set<String> roles, Set<String> permissions) {
}
