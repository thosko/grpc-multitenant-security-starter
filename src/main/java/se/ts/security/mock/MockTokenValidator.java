package se.ts.security.mock;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.BadCredentialsException;
import se.ts.security.GrpcSecurityProperties;
import se.ts.security.TokenClaims;
import se.ts.security.TokenValidator;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Development and testing implementation of {@link TokenValidator}.
 *
 * <p>Supports two token formats:</p>
 *
 * <p><b>Domain-scoped format</b> (recommended when testing multi-domain setups):</p>
 * <pre>tenantId|userId|domain1:PERM_A,PERM_B;domain2:PERM_C</pre>
 * <p>Example: {@code tenant-abc|user-1|invoice:INVOICE_READ,INVOICE_CREATE;orders:ORDER_READ}</p>
 * <p>The validator extracts permissions only from the domains configured in
 * {@code grpc.security.domains}. If {@code domains} is empty, all are included.</p>
 *
 * <p><b>Plain format</b> (convenient for single-service development):</p>
 * <pre>tenantId|userId|PERM_A,PERM_B,PERM_C</pre>
 * <p>Example: {@code tenant-abc|user-1|INVOICE_READ,INVOICE_CREATE,INVOICE_UPDATE}</p>
 * <p>All listed permissions are included regardless of the {@code domains} configuration.</p>
 *
 * <p>Activated when the {@code mock-auth} Spring profile is active and no other
 * {@link TokenValidator} bean is present. Replace with a {@code KeycloakTokenValidator}
 * (annotated {@code @Profile("prod")}) when Keycloak is ready.</p>
 */
public class MockTokenValidator implements TokenValidator {

    private static final Logger LOG = LoggerFactory.getLogger(MockTokenValidator.class);

    private static final String TOKEN_DELIMITER = "\\|";
    private static final String DOMAIN_ENTRY_DELIMITER = ";";
    private static final String DOMAIN_KEY_DELIMITER = ":";
    private static final String PERMISSION_DELIMITER = ",";
    private static final int EXPECTED_PART_COUNT = 3;
    private static final int TENANT_ID_INDEX = 0;
    private static final int USER_ID_INDEX = 1;
    private static final int PERMISSIONS_INDEX = 2;

    private final List<String> configuredDomains;

    /**
     * Constructs the validator using the service's configured domains for filtering.
     *
     * @param properties the security properties specifying which domains this service owns
     */
    public MockTokenValidator(GrpcSecurityProperties properties) {
        this.configuredDomains = properties.getDomains();
    }

    @Override
    public TokenClaims validate(String token) {
        LOG.debug("Validating mock token");
        String[] parts = token.split(TOKEN_DELIMITER);
        if (parts.length != EXPECTED_PART_COUNT) {
            throw new BadCredentialsException(
                    "Invalid mock token format. Expected: tenantId|userId|<permissions>");
        }

        String tenantId = parts[TENANT_ID_INDEX].trim();
        String userId = parts[USER_ID_INDEX].trim();
        String permissionsPart = parts[PERMISSIONS_INDEX].trim();

        if (tenantId.isEmpty() || userId.isEmpty()) {
            throw new BadCredentialsException("tenantId and userId must not be empty");
        }

        Set<String> permissions = isDomainScoped(permissionsPart)
                ? parseDomainScoped(permissionsPart)
                : parsePlain(permissionsPart);

        LOG.debug("Mock token validated: user={}, tenant={}, permissions={}", userId, tenantId, permissions);
        return new TokenClaims(userId, tenantId, permissions);
    }

    /**
     * Returns {@code true} if the permissions part uses the domain-scoped format
     * (i.e. contains a colon separating a domain name from its permissions).
     */
    private boolean isDomainScoped(String permissionsPart) {
        return permissionsPart.contains(DOMAIN_KEY_DELIMITER);
    }

    /**
     * Parses the domain-scoped format: {@code invoice:PERM_A,PERM_B;orders:PERM_C}.
     * Filters to only the configured domains; includes all if none are configured.
     */
    private Set<String> parseDomainScoped(String permissionsPart) {
        Set<String> result = new HashSet<>();
        for (String domainEntry : permissionsPart.split(DOMAIN_ENTRY_DELIMITER)) {
            String[] keyAndPerms = domainEntry.split(DOMAIN_KEY_DELIMITER, 2);
            if (keyAndPerms.length != 2) {
                continue;
            }
            String domain = keyAndPerms[0].trim();
            if (configuredDomains.isEmpty() || configuredDomains.contains(domain)) {
                Arrays.stream(keyAndPerms[1].split(PERMISSION_DELIMITER))
                        .map(String::trim)
                        .filter(p -> !p.isEmpty())
                        .forEach(result::add);
            }
        }
        return result;
    }

    /**
     * Parses the plain format: {@code PERM_A,PERM_B,PERM_C}.
     * All permissions are included; domain filtering does not apply.
     */
    private Set<String> parsePlain(String permissionsPart) {
        return Arrays.stream(permissionsPart.split(PERMISSION_DELIMITER))
                .map(String::trim)
                .filter(p -> !p.isEmpty())
                .collect(Collectors.toSet());
    }
}
