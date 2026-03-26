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
 * <pre>tenantId|userId|domain1:ROLE_A,ROLE_B&gt;PERM_A,PERM_B;domain2:ROLE_C&gt;PERM_C</pre>
 * <p>The {@code &gt;} character separates the role list from the permission list within
 * each domain entry. Both sides are optional:</p>
 * <ul>
 *   <li>{@code invoice:MANAGER&gt;INVOICE_READ_ALL,INVOICE_CREATE} — role(s) and permissions</li>
 *   <li>{@code invoice:MANAGER&gt;} — role only, no permissions</li>
 *   <li>{@code invoice:&gt;INVOICE_READ} — permissions only, no roles (legacy compat)</li>
 *   <li>{@code invoice:INVOICE_READ,INVOICE_CREATE} — no {@code &gt;}, treated as permissions-only
 *       (backward-compatible with the old format)</li>
 * </ul>
 * <p>The validator extracts roles and permissions only from the domains configured in
 * {@code grpc.security.domains}. If {@code domains} is empty, all are included.</p>
 *
 * <p><b>Plain format</b> (convenient for single-service development):</p>
 * <pre>tenantId|userId|PERM_A,PERM_B,PERM_C</pre>
 * <p>Example: {@code tenant-abc|user-1|INVOICE_READ,INVOICE_CREATE,INVOICE_UPDATE}</p>
 * <p>All listed values are treated as permissions; no domain filtering applies.</p>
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
    private static final String ROLE_PERM_DELIMITER = ">";
    private static final String LIST_DELIMITER = ",";
    private static final int EXPECTED_PART_COUNT = 3;
    private static final int TENANT_ID_INDEX = 0;
    private static final int USER_ID_INDEX = 1;
    private static final int CLAIMS_INDEX = 2;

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
                    "Invalid mock token format. Expected: tenantId|userId|<claims>");
        }

        String tenantId = parts[TENANT_ID_INDEX].trim();
        String userId = parts[USER_ID_INDEX].trim();
        String claimsPart = parts[CLAIMS_INDEX].trim();

        if (tenantId.isEmpty() || userId.isEmpty()) {
            throw new BadCredentialsException("tenantId and userId must not be empty");
        }

        RolesAndPermissions extracted = isDomainScoped(claimsPart)
                ? parseDomainScoped(claimsPart)
                : parsePlain(claimsPart);

        LOG.debug("Mock token validated: user={}, tenant={}, roles={}, permissions={}",
                userId, tenantId, extracted.roles(), extracted.permissions());
        return new TokenClaims(userId, tenantId, extracted.roles(), extracted.permissions());
    }

    /**
     * Returns {@code true} if the claims part uses the domain-scoped format
     * (i.e. contains a colon separating a domain name from its claims).
     */
    private boolean isDomainScoped(String claimsPart) {
        return claimsPart.contains(DOMAIN_KEY_DELIMITER);
    }

    /**
     * Parses the domain-scoped format:
     * {@code invoice:MANAGER,AUDITOR>INVOICE_READ_ALL,INVOICE_CREATE;orders:VIEWER>ORDER_READ}.
     * The {@code >} separator splits roles (left) from permissions (right) within each domain.
     * Filters to only the configured domains; includes all if none are configured.
     */
    private RolesAndPermissions parseDomainScoped(String claimsPart) {
        Set<String> roles = new HashSet<>();
        Set<String> permissions = new HashSet<>();

        for (String domainEntry : claimsPart.split(DOMAIN_ENTRY_DELIMITER)) {
            String[] keyAndClaims = domainEntry.split(DOMAIN_KEY_DELIMITER, 2);
            if (keyAndClaims.length != 2) {
                continue;
            }
            String domain = keyAndClaims[0].trim();
            if (!configuredDomains.isEmpty() && !configuredDomains.contains(domain)) {
                continue;
            }

            String claimsSegment = keyAndClaims[1];
            if (claimsSegment.contains(ROLE_PERM_DELIMITER)) {
                String[] rolePerm = claimsSegment.split(ROLE_PERM_DELIMITER, 2);
                splitToSet(rolePerm[0]).forEach(roles::add);
                splitToSet(rolePerm[1]).forEach(permissions::add);
            } else {
                // backward-compatible: no '>' means permissions-only
                splitToSet(claimsSegment).forEach(permissions::add);
            }
        }
        return new RolesAndPermissions(roles, permissions);
    }

    /**
     * Parses the plain format: {@code PERM_A,PERM_B,PERM_C}.
     * All values are treated as permissions; no roles, no domain filtering.
     */
    private RolesAndPermissions parsePlain(String claimsPart) {
        return new RolesAndPermissions(Set.of(), splitToSet(claimsPart));
    }

    private Set<String> splitToSet(String csv) {
        return Arrays.stream(csv.split(LIST_DELIMITER))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
    }

    /** Carries extracted roles and permissions from a single parse pass. */
    private record RolesAndPermissions(Set<String> roles, Set<String> permissions) { }
}
