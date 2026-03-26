package se.ts.security.autoconfigure;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Profile;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import se.ts.security.AuthTenantInterceptor;
import se.ts.security.GrpcSecurityProperties;
import se.ts.security.TokenValidator;
import se.ts.security.mock.MockTokenValidator;

/**
 * Spring Boot auto-configuration for gRPC multi-tenant security.
 *
 * <p>Activated automatically when this starter is on the classpath.
 * Consuming services need only:</p>
 * <ol>
 *   <li>Set {@code grpc.security.domains=<domain>} in {@code application.properties}.</li>
 *   <li>Provide a {@link TokenValidator} bean for production
 *       (e.g. a {@code KeycloakTokenValidator} annotated with {@code @Profile("prod")}).
 *       In development, activate the {@code mock-auth} profile — the mock validator
 *       is provided automatically.</li>
 * </ol>
 *
 * <p>What this auto-configuration registers:</p>
 * <ul>
 *   <li>{@link AuthTenantInterceptor} — global gRPC interceptor (requires a {@link TokenValidator} bean)</li>
 *   <li>{@link MockTokenValidator} — only when {@code mock-auth} profile is active and no other
 *       {@link TokenValidator} is present</li>
 *   <li>A no-op {@link UserDetailsService} — suppresses Spring Boot's auto-generated default
 *       user password log warning (HTTP auth is not used in gRPC-only services)</li>
 * </ul>
 */
@AutoConfiguration
@EnableConfigurationProperties(GrpcSecurityProperties.class)
@EnableMethodSecurity
public class GrpcSecurityAutoConfiguration {

    /**
     * Registers the mock token validator for local development and testing.
     * Only active when the {@code mock-auth} profile is set and no other
     * {@link TokenValidator} bean has been provided by the consuming service.
     *
     * @param properties the security properties (provides configured domains for filtering)
     * @return the mock token validator
     */
    @Bean
    @Profile("mock-auth")
    @ConditionalOnMissingBean(TokenValidator.class)
    public MockTokenValidator mockTokenValidator(GrpcSecurityProperties properties) {
        return new MockTokenValidator(properties);
    }

    /**
     * Registers the global gRPC interceptor.
     * Requires a {@link TokenValidator} bean to be present — either the mock (dev)
     * or a production implementation provided by the consuming service.
     *
     * @param tokenValidator the token validator to use
     * @return the interceptor, registered globally for all gRPC services
     */
    @Bean
    public AuthTenantInterceptor authTenantInterceptor(TokenValidator tokenValidator) {
        return new AuthTenantInterceptor(tokenValidator);
    }

    /**
     * Provides a no-op {@link UserDetailsService} to prevent Spring Boot from
     * auto-configuring an in-memory user with a random password.
     * gRPC services authenticate via bearer tokens, not username/password.
     *
     * @return a {@link UserDetailsService} that rejects all lookups
     */
    @Bean
    @ConditionalOnMissingBean(UserDetailsService.class)
    public UserDetailsService noOpUserDetailsService() {
        return username -> {
            throw new UsernameNotFoundException("HTTP user authentication is not supported. Use bearer tokens.");
        };
    }
}
