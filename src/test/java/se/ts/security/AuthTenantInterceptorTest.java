package se.ts.security;

import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.Status;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthTenantInterceptorTest {

    private static final Metadata.Key<String> AUTHORIZATION_KEY =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);

    @Mock
    private TokenValidator tokenValidator;
    @Mock
    private ServerCall<Object, Object> serverCall;
    @Mock
    private ServerCallHandler<Object, Object> serverCallHandler;

    private AuthTenantInterceptor interceptor;

    @BeforeEach
    void setUp() {
        interceptor = new AuthTenantInterceptor(tokenValidator);
    }

    @AfterEach
    void cleanup() {
        TenantContext.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    void interceptCall_missingHeader_closesWithUnauthenticated() {
        // given
        Metadata headers = new Metadata();

        // when
        interceptor.interceptCall(serverCall, headers, serverCallHandler);

        // then
        ArgumentCaptor<Status> statusCaptor = ArgumentCaptor.forClass(Status.class);
        verify(serverCall).close(statusCaptor.capture(), any());
        assertThat(statusCaptor.getValue().getCode()).isEqualTo(Status.Code.UNAUTHENTICATED);
        verify(serverCallHandler, never()).startCall(any(), any());
    }

    @Test
    void interceptCall_headerWithoutBearerPrefix_closesWithUnauthenticated() {
        // given
        Metadata headers = headersWithRawAuthorization("Basic dXNlcjpwYXNz");

        // when
        interceptor.interceptCall(serverCall, headers, serverCallHandler);

        // then
        ArgumentCaptor<Status> statusCaptor = ArgumentCaptor.forClass(Status.class);
        verify(serverCall).close(statusCaptor.capture(), any());
        assertThat(statusCaptor.getValue().getCode()).isEqualTo(Status.Code.UNAUTHENTICATED);
    }

    @Test
    void interceptCall_invalidToken_closesWithUnauthenticatedAndForwardsMessage() {
        // given
        Metadata headers = headersWithToken("bad-token");
        when(tokenValidator.validate("bad-token"))
                .thenThrow(new BadCredentialsException("token expired"));

        // when
        interceptor.interceptCall(serverCall, headers, serverCallHandler);

        // then
        ArgumentCaptor<Status> statusCaptor = ArgumentCaptor.forClass(Status.class);
        verify(serverCall).close(statusCaptor.capture(), any());
        assertThat(statusCaptor.getValue().getCode()).isEqualTo(Status.Code.UNAUTHENTICATED);
        assertThat(statusCaptor.getValue().getDescription()).isEqualTo("token expired");
    }

    @Test
    void interceptCall_validToken_doesNotCloseCall() {
        // given
        Metadata headers = headersWithToken("tenant-abc|user-1|invoice:EMPLOYEE>INVOICE_READ");
        when(tokenValidator.validate(any())).thenReturn(
                new TokenClaims("user-1", "tenant-abc", Set.of("EMPLOYEE"), Set.of("INVOICE_READ")));
        when(serverCallHandler.startCall(any(), any())).thenReturn(new ServerCall.Listener<>() { });

        // when
        interceptor.interceptCall(serverCall, headers, serverCallHandler);

        // then
        verify(serverCall, never()).close(any(), any());
    }

    @Test
    void interceptCall_validToken_callsValidatorWithRawToken() {
        // given
        Metadata headers = headersWithToken("my-raw-token");
        when(tokenValidator.validate("my-raw-token")).thenReturn(
                new TokenClaims("user-1", "tenant-abc", Set.of(), Set.of()));
        when(serverCallHandler.startCall(any(), any())).thenReturn(new ServerCall.Listener<>() { });

        // when
        interceptor.interceptCall(serverCall, headers, serverCallHandler);

        // then — strips "Bearer " before passing to validator
        verify(tokenValidator).validate("my-raw-token");
    }

    @Test
    void tenantAwareListener_setsTenantContextOnHalfClose() {
        // given
        when(tokenValidator.validate(any())).thenReturn(
                new TokenClaims("user-1", "tenant-abc", Set.of("EMPLOYEE"), Set.of("INVOICE_READ")));

        String[] capturedTenant = {null};
        // Capture is inside the delegate's onHalfClose — that's where runWithContext is active
        when(serverCallHandler.startCall(any(), any())).thenReturn(new ServerCall.Listener<>() {
            @Override
            public void onHalfClose() {
                capturedTenant[0] = TenantContext.getTenantId();
            }
        });

        // when
        ServerCall.Listener<Object> listener =
                interceptor.interceptCall(serverCall, headersWithToken("t"), serverCallHandler);
        listener.onHalfClose();

        // then
        assertThat(capturedTenant[0]).isEqualTo("tenant-abc");
    }

    @Test
    void tenantAwareListener_clearsTenantContextAfterHalfClose() {
        // given
        when(tokenValidator.validate(any())).thenReturn(
                new TokenClaims("user-1", "tenant-abc", Set.of(), Set.of()));
        when(serverCallHandler.startCall(any(), any())).thenReturn(new ServerCall.Listener<>() { });

        // when
        ServerCall.Listener<Object> listener =
                interceptor.interceptCall(serverCall, headersWithToken("t"), serverCallHandler);
        listener.onHalfClose();

        // then — both contexts must be cleared after the callback
        assertThat(TenantContext.getTenantId()).isNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    void tenantAwareListener_setsPermissionsInSecurityContext() {
        // given
        when(tokenValidator.validate(any())).thenReturn(
                new TokenClaims("user-1", "tenant-abc", Set.of(), Set.of("INVOICE_READ", "INVOICE_CREATE")));

        String[] capturedAuthorities = {null};
        // Capture inside the delegate's onHalfClose — that's where SecurityContext is active
        when(serverCallHandler.startCall(any(), any())).thenReturn(new ServerCall.Listener<>() {
            @Override
            public void onHalfClose() {
                var auth = SecurityContextHolder.getContext().getAuthentication();
                if (auth != null) {
                    capturedAuthorities[0] = auth.getAuthorities().stream()
                            .map(a -> a.getAuthority())
                            .sorted()
                            .reduce((a, b) -> a + "," + b)
                            .orElse("");
                }
            }
        });

        // when
        ServerCall.Listener<Object> listener =
                interceptor.interceptCall(serverCall, headersWithToken("t"), serverCallHandler);
        listener.onHalfClose();

        // then
        assertThat(capturedAuthorities[0]).isEqualTo("INVOICE_CREATE,INVOICE_READ");
    }

    @Test
    void tenantAwareListener_setsRolesAsRolePrefixedAuthorities() {
        // given
        when(tokenValidator.validate(any())).thenReturn(
                new TokenClaims("user-1", "tenant-abc", Set.of("MANAGER"), Set.of("INVOICE_READ_ALL")));

        String[] capturedAuthorities = {null};
        // Capture inside the delegate's onHalfClose — that's where SecurityContext is active
        when(serverCallHandler.startCall(any(), any())).thenReturn(new ServerCall.Listener<>() {
            @Override
            public void onHalfClose() {
                var auth = SecurityContextHolder.getContext().getAuthentication();
                if (auth != null) {
                    capturedAuthorities[0] = auth.getAuthorities().stream()
                            .map(a -> a.getAuthority())
                            .sorted()
                            .reduce((a, b) -> a + "," + b)
                            .orElse("");
                }
            }
        });

        // when
        ServerCall.Listener<Object> listener =
                interceptor.interceptCall(serverCall, headersWithToken("t"), serverCallHandler);
        listener.onHalfClose();

        // then — both ROLE_MANAGER and INVOICE_READ_ALL must be present
        assertThat(capturedAuthorities[0]).isEqualTo("INVOICE_READ_ALL,ROLE_MANAGER");
    }

    private Metadata headersWithToken(String token) {
        return headersWithRawAuthorization("Bearer " + token);
    }

    private Metadata headersWithRawAuthorization(String value) {
        Metadata headers = new Metadata();
        headers.put(AUTHORIZATION_KEY, value);
        return headers;
    }
}
