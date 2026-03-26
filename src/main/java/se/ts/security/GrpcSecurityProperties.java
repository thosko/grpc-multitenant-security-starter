package se.ts.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * Configuration properties for the gRPC multi-tenant security starter.
 *
 * <p>Each microservice declares which domain(s) it owns. The {@link AuthTenantInterceptor}
 * uses this to extract only the relevant permissions from the access token, ignoring
 * permissions that belong to other services.</p>
 *
 * <p>Example configuration:</p>
 * <pre>
 * # Single domain (most services)
 * grpc.security.domains=invoice
 *
 * # Multiple domains (gateway or composite service)
 * grpc.security.domains=invoice,billing
 * </pre>
 */
@ConfigurationProperties(prefix = "grpc.security")
public class GrpcSecurityProperties {

    /**
     * The domain name(s) this service is responsible for.
     * Must match the domain keys present in the access token's service-claim ({@code svc}).
     * If empty, all permissions from the token are granted (useful for gateway services).
     */
    private List<String> domains = List.of();

    /**
     * Returns the configured domains for this service.
     *
     * @return list of domain names; empty means all domains are accepted
     */
    public List<String> getDomains() {
        return domains;
    }

    /**
     * Sets the domains this service should extract permissions from.
     *
     * @param domains list of domain names
     */
    public void setDomains(List<String> domains) {
        this.domains = domains;
    }
}
