package se.ts.security;

/**
 * Contract for validating bearer tokens and extracting domain-filtered claims.
 *
 * <p>The implementation is swapped via Spring profiles or bean presence:</p>
 * <ul>
 *   <li>{@code mock-auth} profile — {@link se.ts.security.mock.MockTokenValidator}
 *       parses a structured plain-text token for development and testing.</li>
 *   <li>Production — provide a {@code KeycloakTokenValidator} bean that validates
 *       JWTs against the Keycloak JWKS endpoint and extracts the {@code svc} claim.</li>
 * </ul>
 *
 * <p>Implementations are responsible for domain filtering: the returned
 * {@link TokenClaims#permissions()} must already be reduced to the domains
 * configured in {@link GrpcSecurityProperties#getDomains()}.</p>
 */
public interface TokenValidator {

    /**
     * Validates the given token and returns domain-filtered claims.
     *
     * @param token the raw token string, without the {@code Bearer } prefix
     * @return validated and domain-filtered {@link TokenClaims}
     * @throws org.springframework.security.core.AuthenticationException if the token
     *         is invalid, expired, or malformed
     */
    TokenClaims validate(String token);
}
