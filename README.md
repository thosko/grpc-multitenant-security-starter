# gRPC Multi-Tenant Security Starter

A Spring Boot auto-configuration starter that adds bearer-token authentication,
per-domain permission extraction, and tenant context propagation to any gRPC microservice
with a single dependency and a few lines of configuration.

---

## Table of Contents

1. [Overview](#overview)
2. [How It Works](#how-it-works)
   - [Authentication Flow](#authentication-flow)
   - [Domain-Scoped Permissions](#domain-scoped-permissions)
   - [Tenant Isolation](#tenant-isolation)
3. [How To Use This Starter](#how-to-use-this-starter)
   - [Step 1 — Add the Dependency](#step-1--add-the-dependency)
   - [Step 2 — Configure the Domain](#step-2--configure-the-domain)
   - [Step 3 — Define Your Permissions and Roles](#step-3--define-your-permissions-and-roles)
   - [Step 4 — Guard Service Methods](#step-4--guard-service-methods)
   - [Step 5 — Read the Tenant ID](#step-5--read-the-tenant-id)
4. [Development — Running with the Mock Validator](#development--running-with-the-mock-validator)
   - [Mock Token Format](#mock-token-format)
   - [Testing with grpcurl](#testing-with-grpcurl)
5. [Production — Implementing a Keycloak Validator](#production--implementing-a-keycloak-validator)
   - [Expected Token Structure](#expected-token-structure)
   - [Implementing KeycloakTokenValidator](#implementing-keycloaktokenvalidator)
   - [Keycloak Protocol Mapper](#keycloak-protocol-mapper)
6. [Multi-Domain Services](#multi-domain-services)
7. [Configuration Reference](#configuration-reference)
8. [Public API Reference](#public-api-reference)
9. [Versioning](#versioning)

---

## Overview

| What you get | How |
|---|---|
| Bearer token authentication on every gRPC call | `AuthTenantInterceptor` (auto-registered globally) |
| `@PreAuthorize` on service methods | `@EnableMethodSecurity` (auto-configured) |
| Tenant ID available anywhere in the call thread | `TenantContext.getTenantId()` |
| Domain-filtered permissions from the access token | `grpc.security.domains=<your-domain>` |
| Zero-setup development tokens | `MockTokenValidator` (active on `mock-auth` profile) |
| Easy swap to Keycloak | Implement `TokenValidator`, annotate `@Profile("prod")` |

**What you do NOT get** — and deliberately so:

- No `Role` or `Permission` enums. Those are domain concepts and belong in your service, not this library.
- No role-to-permission mapping code. The access token carries permissions directly (see [Domain-Scoped Permissions](#domain-scoped-permissions)).

---

## How It Works

### Authentication Flow

```
gRPC request arrives
        │
        ▼
AuthTenantInterceptor
        │
        ├── 1. Read "authorization: Bearer <token>" from gRPC metadata
        │        └── Missing or malformed → close call with UNAUTHENTICATED
        │
        ├── 2. TokenValidator.validate(token)
        │        ├── mock-auth profile → MockTokenValidator (plain text)
        │        └── prod profile      → KeycloakTokenValidator (JWT + JWKS)
        │
        ├── 3. Extract TokenClaims { subject, tenantId, roles, permissions }
        │        └── both are already filtered to grpc.security.domains
        │
        ├── 4. Set Spring SecurityContext
        │        ├── permissions registered as-is  → hasAuthority('INVOICE_READ_ALL')
        │        └── roles registered with prefix  → hasRole('MANAGER') / ROLE_MANAGER
        │
        ├── 5. Set TenantContext (thread-local)
        │
        └── 6. Call proceeds to your service method
                 │
                 ▼
        @PreAuthorize("hasAuthority('INVOICE_READ')")
        public Invoice getInvoice(...)
```

Both the `SecurityContext` and `TenantContext` are cleared after every request,
including on cancellation, preventing thread-local leaks in the gRPC thread pool.

### Domain-Scoped Permissions

Each microservice owns one or more **domains**. The access token carries permissions
grouped by domain under an `svc` claim:

```json
{
  "sub": "user-123",
  "tenant_id": "tenant-abc",
  "svc": {
    "invoice": {
      "roles":       ["MANAGER"],
      "permissions": ["INVOICE_READ_ALL", "INVOICE_CREATE", "INVOICE_UPDATE"]
    },
    "orders": {
      "roles":       ["VIEWER"],
      "permissions": ["ORDER_READ"]
    }
  }
}
```

The invoice service is configured with `grpc.security.domains=invoice` and only sees
the `invoice` entry. Roles become `ROLE_MANAGER` and permissions become `INVOICE_READ_ALL`,
`INVOICE_CREATE`, `INVOICE_UPDATE` as Spring `GrantedAuthority` instances. The orders service
never sees these, even though the same token is used.

This means:
- Use `hasAuthority('INVOICE_READ_ALL')` to check a permission, `hasRole('MANAGER')` to check a role.
- Prefer permission checks in `@PreAuthorize` — they encode the exact access scope and need no role knowledge.
- The role/permission population happens in Keycloak (via a Protocol Mapper), not in service code.
- Adding a new permission requires updating Keycloak and your `@PreAuthorize` annotation. Nothing else.

### Tenant Isolation

The `tenant_id` claim is extracted from the token and stored in `TenantContext`
for the duration of the call. Read it wherever you need it:

```java
String tenantId = TenantContext.getTenantId();
```

A user cannot claim a tenant they do not belong to — the tenant ID comes from the
validated token, not from the request payload.

---

## How To Use This Starter

### Step 1 — Add the Dependency

```xml
<dependency>
    <groupId>se.ts</groupId>
    <artifactId>grpc-multitenant-security-starter</artifactId>
    <version>1.0.0</version>
</dependency>
```

That is the only dependency you need to add. Spring Boot auto-configuration
takes care of the rest.

### Step 2 — Configure the Domain

In `application.properties`, declare which domain this service owns:

```properties
# The name must match the key used in the access token's svc claim
grpc.security.domains=invoice

# Use mock-auth for local development (see section 4)
spring.profiles.active=mock-auth
```

### Step 3 — Define Your Permissions and Roles

Define your permissions as an enum in your service's domain layer.
This code lives in **your service**, not in the starter:

```java
// Your service: se.ts.invoice.domain.security.Permission
public enum Permission {
    INVOICE_READ,       // EMPLOYEE level — own-scope read
    INVOICE_READ_ALL,   // MANAGER level — full read across the tenant
    INVOICE_CREATE,
    INVOICE_UPDATE,
    INVOICE_DELETE
}
```

Define your roles with the permissions each one grants. To add a new role or extend
an existing one, only this enum ever needs to change:

```java
// Your service: se.ts.invoice.domain.security.Role
public enum Role {

    ADMIN(EnumSet.allOf(Permission.class)),

    MANAGER(EnumSet.of(
            Permission.INVOICE_READ_ALL,
            Permission.INVOICE_CREATE,
            Permission.INVOICE_UPDATE
    )),

    EMPLOYEE(EnumSet.of(Permission.INVOICE_READ)),

    USER(EnumSet.noneOf(Permission.class));

    private final Set<Permission> permissions;

    Role(Set<Permission> permissions) {
        this.permissions = Collections.unmodifiableSet(permissions);
    }

    public Set<Permission> getPermissions() {
        return permissions;
    }
}
```

The role-to-permission expansion happens in Keycloak (see [Keycloak Protocol Mapper](#keycloak-protocol-mapper)).
Your service code never needs to map roles — it only ever checks permissions.

### Step 4 — Guard Service Methods

Annotate service methods with `@PreAuthorize`, referencing permission names directly.
The starter enables Spring Security method security automatically:

```java
@Service
public class InvoiceService {

    // EMPLOYEE (INVOICE_READ) sees own-scope invoices; MANAGER (INVOICE_READ_ALL) sees all
    @PreAuthorize("hasAuthority('INVOICE_READ') or hasAuthority('INVOICE_READ_ALL')")
    public Invoice getInvoice(String id, String tenantId) {
        return invoiceRepository.findById(id, tenantId)
                .orElseThrow(() -> new InvoiceNotFoundException(id));
    }

    @PreAuthorize("hasAuthority('INVOICE_CREATE')")
    public Invoice createInvoice(String tenantId, ...) {
        // TenantContext.getTenantId() is also available here
    }

    @PreAuthorize("hasAuthority('INVOICE_DELETE')")
    public void deleteInvoice(String id, String tenantId) { ... }
}
```

If the caller does not have the required permission, Spring Security throws
`AccessDeniedException` before the method body is entered.
Map this to gRPC status `PERMISSION_DENIED` in your gRPC service layer.

### Step 5 — Read the Tenant ID

The tenant ID is available as a static thread-local for the duration of the call.
Read it in your gRPC adapter and pass it explicitly to your service layer:

```java
@GrpcService
public class InvoiceGrpcService extends InvoiceServiceGrpc.InvoiceServiceImplBase {

    private final InvoiceService invoiceService;

    @Override
    public void createInvoice(CreateInvoiceRequest request,
                              StreamObserver<CreateInvoiceResponse> observer) {
        // Read tenant from context — set by AuthTenantInterceptor before this method runs
        String tenantId = TenantContext.getTenantId();

        Invoice invoice = invoiceService.createInvoice(tenantId, ...);
        // ...
    }
}
```

Your repository layer uses the tenant ID to scope all queries:

```java
public Optional<Invoice> findById(String id, String tenantId) {
    return Optional.ofNullable(invoices.get(id))
            .filter(inv -> tenantId.equals(inv.getTenantId()));
}
```

---

## Development — Running with the Mock Validator

Activate the `mock-auth` Spring profile and the `MockTokenValidator` is
auto-configured for you. No Keycloak instance is needed.

```properties
# application.properties
spring.profiles.active=mock-auth
grpc.security.domains=invoice
```

### Mock Token Format

Tokens are plain strings passed as the `authorization: Bearer <token>` gRPC metadata header.
Two formats are supported:

**Domain-scoped** — use when testing multi-domain setups or verifying domain filtering.
Within each domain entry, `>` separates the role list (left) from the permission list (right):

```
tenantId|userId|domain1:ROLE_A,ROLE_B>PERM_A,PERM_B;domain2:ROLE_C>PERM_C
```

Both sides of `>` are optional:

| Segment | Meaning |
|---|---|
| `invoice:MANAGER>INVOICE_READ_ALL,INVOICE_CREATE` | Role MANAGER + two permissions |
| `invoice:MANAGER>` | Role only, no permissions |
| `invoice:>INVOICE_READ` | Permission only, no role |
| `invoice:INVOICE_READ` | No `>` — treated as permission-only (backward-compatible) |

Example tokens with `grpc.security.domains=invoice`:

| Token | Roles granted | Permissions granted |
|---|---|---|
| `tenant-abc\|user-1\|invoice:MANAGER>INVOICE_READ_ALL,INVOICE_CREATE` | ROLE_MANAGER | INVOICE_READ_ALL, INVOICE_CREATE |
| `tenant-abc\|user-2\|invoice:EMPLOYEE>INVOICE_READ` | ROLE_EMPLOYEE | INVOICE_READ |
| `tenant-abc\|user-3\|invoice:MANAGER>INVOICE_READ_ALL;orders:VIEWER>ORDER_READ` | ROLE_MANAGER | INVOICE_READ_ALL (orders filtered out) |
| `tenant-xyz\|user-4\|invoice:EMPLOYEE>INVOICE_READ` | ROLE_EMPLOYEE | INVOICE_READ (isolated from tenant-abc) |

**Plain** — convenient for single-service development; domain filtering does not apply,
and all listed values are treated as permissions (no roles):

```
tenantId|userId|PERM_A,PERM_B,PERM_C
```

| Token | Granted |
|---|---|
| `tenant-abc\|user-1\|INVOICE_READ_ALL,INVOICE_CREATE,INVOICE_UPDATE,INVOICE_DELETE` | All four permissions |
| `tenant-abc\|user-2\|INVOICE_READ` | Restricted read only |
| `tenant-abc\|user-3\|` | No permissions (empty — call will fail @PreAuthorize checks) |

### Testing with grpcurl

Install [grpcurl](https://github.com/fullstorydev/grpcurl), then send a request with a mock token:

```bash
# Manager access on tenant-abc
grpcurl \
  -plaintext \
  -H 'authorization: Bearer tenant-abc|user-1|invoice:MANAGER>INVOICE_READ_ALL,INVOICE_CREATE,INVOICE_UPDATE' \
  -d '{ "customer_id": "cust-1", "customer_name": "Acme Corp", ... }' \
  localhost:9090 se.ts.invoice.v1.InvoiceService/CreateInvoice

# Employee access — CreateInvoice will be rejected with PERMISSION_DENIED
grpcurl \
  -plaintext \
  -H 'authorization: Bearer tenant-abc|user-2|invoice:EMPLOYEE>INVOICE_READ' \
  -d '{ ... }' \
  localhost:9090 se.ts.invoice.v1.InvoiceService/CreateInvoice

# Different tenant — data from tenant-abc is not visible
grpcurl \
  -plaintext \
  -H 'authorization: Bearer tenant-xyz|user-1|invoice:EMPLOYEE>INVOICE_READ' \
  localhost:9090 se.ts.invoice.v1.InvoiceService/ListInvoices
```

---

## Production — Implementing a Keycloak Validator

### Expected Token Structure

The Keycloak JWT must contain a `tenant_id` claim and an `svc` claim with
domain-keyed objects carrying `roles` and `permissions` arrays:

```json
{
  "sub": "a1b2c3d4-...",
  "tenant_id": "tenant-abc",
  "svc": {
    "invoice": {
      "roles":       ["MANAGER"],
      "permissions": ["INVOICE_READ_ALL", "INVOICE_CREATE", "INVOICE_UPDATE"]
    },
    "orders": {
      "roles":       ["VIEWER"],
      "permissions": ["ORDER_READ"]
    }
  }
}
```

The `svc` claim is populated by a custom Keycloak Protocol Mapper
(see [Keycloak Protocol Mapper](#keycloak-protocol-mapper)).

### Implementing KeycloakTokenValidator

Add a JWT parsing library to your service's `pom.xml`:

```xml
<dependency>
    <groupId>com.nimbusds</groupId>
    <artifactId>nimbus-jose-jwt</artifactId>
    <version>9.37.3</version>
</dependency>
```

Implement `TokenValidator` in your service, annotated `@Profile("prod")`:

```java
@Component
@Profile("prod")
public class KeycloakTokenValidator implements TokenValidator {

    private static final String SVC_CLAIM = "svc";
    private static final String TENANT_ID_CLAIM = "tenant_id";

    private final JWKSource<SecurityContext> jwkSource;
    private final GrpcSecurityProperties properties;

    public KeycloakTokenValidator(GrpcSecurityProperties properties,
                                  @Value("${keycloak.jwks-uri}") String jwksUri) {
        this.properties = properties;
        this.jwkSource = new RemoteJWKSet<>(new URL(jwksUri));
    }

    @Override
    public TokenClaims validate(String token) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            JWSVerifier verifier = new RSASSAVerifier(resolvePublicKey(jwt));

            if (!jwt.verify(verifier)) {
                throw new BadCredentialsException("JWT signature verification failed");
            }

            JWTClaimsSet claims = jwt.getJWTClaimsSet();

            if (claims.getExpirationTime().before(new Date())) {
                throw new CredentialsExpiredException("JWT has expired");
            }

            String subject  = claims.getSubject();
            String tenantId = claims.getStringClaim(TENANT_ID_CLAIM);
            Set<String> roles       = extractList(claims, "roles");
            Set<String> permissions = extractList(claims, "permissions");

            return new TokenClaims(subject, tenantId, roles, permissions);

        } catch (ParseException | JOSEException e) {
            throw new BadCredentialsException("Invalid JWT: " + e.getMessage(), e);
        }
    }

    @SuppressWarnings("unchecked")
    private Set<String> extractList(JWTClaimsSet claims, String key) throws ParseException {
        // svc claim: { "invoice": { "roles": [...], "permissions": [...] }, ... }
        Map<String, Object> svc = (Map<String, Object>) claims.getClaim(SVC_CLAIM);
        if (svc == null) {
            return Set.of();
        }

        Set<String> result = new HashSet<>();
        List<String> domains = properties.getDomains();

        for (Map.Entry<String, Object> entry : svc.entrySet()) {
            if (domains.isEmpty() || domains.contains(entry.getKey())) {
                Map<String, Object> domainClaims = (Map<String, Object>) entry.getValue();
                List<String> values = (List<String>) domainClaims.getOrDefault(key, List.of());
                result.addAll(values);
            }
        }
        return result;
    }
}
```

Add the Keycloak JWKS URI to `application-prod.properties`:

```properties
keycloak.jwks-uri=https://keycloak.example.com/realms/your-realm/protocol/openid-connect/certs
grpc.security.domains=invoice
```

### Keycloak Protocol Mapper

To populate the `svc` claim in the Keycloak token, create a JavaScript Protocol Mapper
on your Keycloak client:

1. In Keycloak Admin → your client → **Client Scopes** → **Add mapper** → **By configuration** → **Script Mapper**
2. Name: `svc-permissions`
3. Token Claim Name: `svc`
4. Script:

```javascript
// Maps Keycloak realm roles to domain roles + permissions in the svc claim.
// Each domain entry is { roles: [...], permissions: [...] }.
// Add a new block for each service domain.
var userRoles = user.getRoleMappings().getRealmMappingsStream()
    .map(function(r) { return r.getName(); })
    .collect(java.util.stream.Collectors.toList());

var invoiceRoles = [];
var invoicePerms = [];

if (userRoles.contains('invoice-admin')) {
    invoiceRoles = ['ADMIN'];
    invoicePerms = ['INVOICE_READ','INVOICE_READ_ALL','INVOICE_CREATE','INVOICE_UPDATE','INVOICE_DELETE'];
} else if (userRoles.contains('invoice-manager')) {
    invoiceRoles = ['MANAGER'];
    invoicePerms = ['INVOICE_READ_ALL','INVOICE_CREATE','INVOICE_UPDATE'];
} else if (userRoles.contains('invoice-employee')) {
    invoiceRoles = ['EMPLOYEE'];
    invoicePerms = ['INVOICE_READ'];
}

var ordersRoles = [];
var ordersPerms = [];

if (userRoles.contains('orders-admin')) {
    ordersRoles = ['ADMIN'];
    ordersPerms = ['ORDER_READ','ORDER_CREATE','ORDER_UPDATE','ORDER_DELETE'];
} else if (userRoles.contains('orders-viewer')) {
    ordersRoles = ['VIEWER'];
    ordersPerms = ['ORDER_READ'];
}

var svc = {};
if (invoiceRoles.length > 0) {
    svc['invoice'] = { roles: invoiceRoles, permissions: invoicePerms };
}
if (ordersRoles.length > 0) {
    svc['orders'] = { roles: ordersRoles, permissions: ordersPerms };
}

token.setOtherClaims('svc', svc);
```

The resulting token will contain only the domains the user has roles for,
keeping token size proportional to actual access.

---

## Multi-Domain Services

A service that handles more than one domain (e.g. a gateway or a combined
invoice + billing service) lists all its domains as a comma-separated value:

```properties
grpc.security.domains=invoice,billing
```

The interceptor extracts the **union** of permissions from both domains and
grants them all. `@PreAuthorize("hasAuthority('BILLING_READ')")` works exactly
the same way as for a single-domain service.

---

## Configuration Reference

| Property | Type | Default | Description |
|---|---|---|---|
| `grpc.security.domains` | `List<String>` | `[]` (empty) | Domain name(s) to extract permissions from. Empty means all domains in the token are accepted. |

---

## Public API Reference

All classes in `se.ts.security` are part of the public API and follow semantic versioning.

| Class / Interface | Description |
|---|---|
| `TokenValidator` | Interface to implement for custom token validation (e.g. Keycloak JWT). |
| `TokenClaims` | Record returned by `TokenValidator`: `subject`, `tenantId`, `roles`, `permissions`. |
| `TenantContext` | Static thread-local. Call `getTenantId()` anywhere in the request thread. |
| `GrpcSecurityProperties` | Bound to `grpc.security.*`. Inject to read `domains` in your own `TokenValidator`. |
| `AuthTenantInterceptor` | The gRPC interceptor. Auto-registered; you do not instantiate it directly. |
| `MockTokenValidator` | Active on `mock-auth` profile. Do not reference directly in production code. |

---

## Versioning

This library follows [Semantic Versioning](https://semver.org).

| Change type | Version bump |
|---|---|
| Breaking change to any class in `se.ts.security` | **MAJOR** |
| New bean, property, or interface in `se.ts.security` | **MINOR** |
| Bug fix, internal refactor, documentation | **PATCH** |

Build and install locally:

```bash
mvn clean install
```

The `spring-boot-maven-plugin` is intentionally configured with `<skip>true</skip>` to
prevent repackaging into an executable jar — this is a library, not an application.
