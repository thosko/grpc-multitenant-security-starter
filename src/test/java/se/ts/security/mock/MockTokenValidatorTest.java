package se.ts.security.mock;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import se.ts.security.GrpcSecurityProperties;
import se.ts.security.TokenClaims;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MockTokenValidatorTest {

    // --- Plain format ---

    @Test
    void validate_plainFormat_returnsAllPermissions() {
        // given
        MockTokenValidator validator = validatorWithDomains();

        // when
        TokenClaims claims = validator.validate("tenant-abc|user-1|INVOICE_READ,INVOICE_CREATE");

        // then
        assertThat(claims.tenantId()).isEqualTo("tenant-abc");
        assertThat(claims.subject()).isEqualTo("user-1");
        assertThat(claims.permissions()).containsExactlyInAnyOrder("INVOICE_READ", "INVOICE_CREATE");
    }

    @Test
    void validate_plainFormat_ignoredByDomainConfig_stillReturnsAll() {
        // given — domain configured, but plain format bypasses domain filtering
        MockTokenValidator validator = validatorWithDomains("invoice");

        // when
        TokenClaims claims = validator.validate("tenant-abc|user-1|INVOICE_READ,ORDER_READ");

        // then — both included because plain format has no domain prefix to filter
        assertThat(claims.permissions()).containsExactlyInAnyOrder("INVOICE_READ", "ORDER_READ");
    }

    // --- Domain-scoped format ---

    @Test
    void validate_domainScopedFormat_extractsConfiguredDomain() {
        // given
        MockTokenValidator validator = validatorWithDomains("invoice");

        // when
        TokenClaims claims = validator.validate(
                "tenant-abc|user-1|invoice:INVOICE_READ,INVOICE_CREATE;orders:ORDER_READ");

        // then — only invoice permissions extracted
        assertThat(claims.permissions()).containsExactlyInAnyOrder("INVOICE_READ", "INVOICE_CREATE");
    }

    @Test
    void validate_domainScopedFormat_multipleDomains_extractsUnion() {
        // given
        MockTokenValidator validator = validatorWithDomains("invoice", "billing");

        // when
        TokenClaims claims = validator.validate(
                "tenant-abc|user-1|invoice:INVOICE_READ;billing:BILLING_READ;orders:ORDER_READ");

        // then — invoice + billing included, orders excluded
        assertThat(claims.permissions()).containsExactlyInAnyOrder("INVOICE_READ", "BILLING_READ");
    }

    @Test
    void validate_domainScopedFormat_noDomainConfig_returnsAllDomains() {
        // given — no configured domains = accept everything
        MockTokenValidator validator = validatorWithDomains();

        // when
        TokenClaims claims = validator.validate(
                "tenant-abc|user-1|invoice:INVOICE_READ;orders:ORDER_READ");

        // then
        assertThat(claims.permissions()).containsExactlyInAnyOrder("INVOICE_READ", "ORDER_READ");
    }

    @Test
    void validate_domainScopedFormat_domainNotInToken_returnsEmptyPermissions() {
        // given — service configured for "billing" but token only has "invoice"
        MockTokenValidator validator = validatorWithDomains("billing");

        // when
        TokenClaims claims = validator.validate(
                "tenant-abc|user-1|invoice:INVOICE_READ,INVOICE_CREATE");

        // then
        assertThat(claims.permissions()).isEmpty();
    }

    // --- Field extraction ---

    @Test
    void validate_trimsWhitespaceFromFields() {
        // given
        MockTokenValidator validator = validatorWithDomains();

        // when
        TokenClaims claims = validator.validate(" tenant-abc | user-1 | INVOICE_READ ");

        // then
        assertThat(claims.tenantId()).isEqualTo("tenant-abc");
        assertThat(claims.subject()).isEqualTo("user-1");
    }

    // --- Error cases ---

    @Test
    void validate_missingParts_throwsBadCredentialsException() {
        MockTokenValidator validator = validatorWithDomains();

        assertThatThrownBy(() -> validator.validate("tenant-abc|user-1"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("Invalid mock token format");
    }

    @Test
    void validate_tooManyParts_throwsBadCredentialsException() {
        MockTokenValidator validator = validatorWithDomains();

        assertThatThrownBy(() -> validator.validate("a|b|PERM|extra"))
                .isInstanceOf(BadCredentialsException.class);
    }

    @Test
    void validate_emptyTenantId_throwsBadCredentialsException() {
        MockTokenValidator validator = validatorWithDomains();

        assertThatThrownBy(() -> validator.validate("|user-1|INVOICE_READ"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("tenantId and userId must not be empty");
    }

    @Test
    void validate_emptyUserId_throwsBadCredentialsException() {
        MockTokenValidator validator = validatorWithDomains();

        assertThatThrownBy(() -> validator.validate("tenant-abc||INVOICE_READ"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessageContaining("tenantId and userId must not be empty");
    }

    // --- Helpers ---

    private MockTokenValidator validatorWithDomains(String... domains) {
        GrpcSecurityProperties props = new GrpcSecurityProperties();
        props.setDomains(List.of(domains));
        return new MockTokenValidator(props);
    }
}
