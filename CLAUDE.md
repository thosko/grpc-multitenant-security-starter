# gRPC Multi-Tenant Security Starter — Development Guidelines

## What This Project Is

A Spring Boot auto-configuration starter (`se.ts:grpc-multitenant-security-starter`) that provides
bearer-token authentication, per-domain permission extraction, and tenant context propagation for
gRPC microservices. It is a **library**, not an application — it must never contain a `main` method
or service-specific domain logic.

## Architecture Principles

- This is pure infrastructure — no business domain concepts belong here
- The starter exposes contracts (interfaces, records, properties) that consuming services implement
- `TokenValidator` is the primary extension point: consuming services provide their own implementation
  (e.g. `KeycloakTokenValidator`) via a Spring `@Profile("prod")` bean
- Follow SOLID principles at all times
- Prefer composition over inheritance

## Project Structure

```
se.ts.security                    ← public API (stable, versioned)
  TenantContext                   ← thread-local tenant ID holder
  TokenClaims                     ← validated claims record (subject, tenantId, permissions)
  TokenValidator                  ← interface: the Keycloak swap point
  GrpcSecurityProperties          ← @ConfigurationProperties for grpc.security.domains
  AuthTenantInterceptor           ← @GrpcGlobalServerInterceptor, sets SecurityContext + TenantContext

se.ts.security.mock               ← development/test support
  MockTokenValidator              ← @Profile("mock-auth"), parses plain-text tokens

se.ts.security.autoconfigure      ← Spring Boot auto-configuration (internal)
  GrpcSecurityAutoConfiguration   ← registers beans, @EnableMethodSecurity
```

## Token Model

Access tokens carry a `svc` claim structured by domain:

```json
{
  "sub": "user-123",
  "tenant_id": "tenant-abc",
  "svc": {
    "invoice": ["INVOICE_READ", "INVOICE_CREATE"],
    "orders":  ["ORDER_READ"]
  }
}
```

The interceptor reads only the domains configured in `grpc.security.domains` and passes the
resulting flat `Set<String>` of permissions into Spring Security as `GrantedAuthority` instances.
Service methods use `@PreAuthorize("hasAuthority('INVOICE_READ')")` — they never know about domains.

## Mock Token Formats

**Domain-scoped** (use when testing multi-domain scenarios):
```
tenantId|userId|domain1:PERM_A,PERM_B;domain2:PERM_C
```
Example: `tenant-abc|user-1|invoice:INVOICE_READ,INVOICE_CREATE;orders:ORDER_READ`
→ With `grpc.security.domains=invoice`, only `INVOICE_READ` and `INVOICE_CREATE` are granted.

**Plain** (convenient for single-service development):
```
tenantId|userId|PERM_A,PERM_B
```
Example: `tenant-abc|user-1|INVOICE_READ,INVOICE_CREATE`
→ All listed permissions are granted regardless of the `domains` configuration.

## How Consuming Services Use This Starter

1. Add the dependency to `pom.xml`:
   ```xml
   <dependency>
       <groupId>se.ts</groupId>
       <artifactId>grpc-multitenant-security-starter</artifactId>
       <version>1.0.0</version>
   </dependency>
   ```

2. Configure the domain in `application.properties`:
   ```properties
   grpc.security.domains=invoice
   spring.profiles.active=mock-auth   # dev only
   ```

3. For production, provide a `TokenValidator` bean:
   ```java
   @Component
   @Profile("prod")
   public class KeycloakTokenValidator implements TokenValidator { ... }
   ```

4. No other security code is needed in the consuming service.
   `Role` and `Permission` enums stay in the service's own domain layer — they are not part of this starter.

## Adding a New Production TokenValidator

- Implement `se.ts.security.TokenValidator`
- Annotate with `@Component` and `@Profile("prod")` (or appropriate profile)
- Read the `svc` claim from the JWT and filter by `GrpcSecurityProperties.getDomains()`
- Return a `TokenClaims` record with domain-filtered permissions
- The `MockTokenValidator` will not be created if a `TokenValidator` bean already exists
  (`@ConditionalOnMissingBean(TokenValidator.class)` in auto-configuration)

## Coding Standards

- All public methods must have Javadoc comments
- No magic numbers — use named constants
- Never swallow exceptions silently; always log with meaningful context
- Throw `org.springframework.security.core.AuthenticationException` subclasses on token failures

## Naming Conventions

- Classes: PascalCase
- Methods/variables: camelCase
- Constants: UPPER_SNAKE_CASE
- Packages: lowercase — `se.ts.security`, `se.ts.security.mock`, `se.ts.security.autoconfigure`

## Testing

- Write unit tests for all logic (JUnit 5 + Mockito + AssertJ)
- Follow the Given-When-Then pattern
- Aim for 80%+ test coverage
- `MockTokenValidator` tests must cover both token formats (plain and domain-scoped) and all error paths
- `AuthTenantInterceptorTest` must verify that `TenantContext` and `SecurityContext` are set
  before the call and cleared after, including on cancellation

## Versioning & Release

- This library follows semantic versioning: `MAJOR.MINOR.PATCH`
- Breaking changes to any class in `se.ts.security` (public API) require a MAJOR version bump
- Adding new beans or properties in `se.ts.security.autoconfigure` is a MINOR change
- Bug fixes and non-breaking additions are PATCH changes
- The `spring-boot-maven-plugin` is configured with `<skip>true</skip>` — this is intentional;
  it prevents repackaging into an executable jar

## Tools & Libraries

- Build: Maven (library packaging, not executable jar)
- Spring Boot: 3.2.4 (auto-configuration, `@ConfigurationProperties`, `@EnableMethodSecurity`)
- gRPC Spring Boot Starter: 3.1.0.RELEASE (`@GrpcGlobalServerInterceptor`, `ServerInterceptor`)
- Spring Security: managed by Spring Boot BOM
- Testing: JUnit 5, Mockito, AssertJ
- Logging: SLF4J + Logback
