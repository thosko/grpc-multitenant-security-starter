package se.ts.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TenantContextTest {

    @AfterEach
    void cleanup() {
        TenantContext.clear();
    }

    @Test
    void getTenantId_beforeSet_returnsNull() {
        assertThat(TenantContext.getTenantId()).isNull();
    }

    @Test
    void setAndGet_returnsSameValue() {
        // when
        TenantContext.setTenantId("tenant-abc");

        // then
        assertThat(TenantContext.getTenantId()).isEqualTo("tenant-abc");
    }

    @Test
    void clear_removesValue() {
        // given
        TenantContext.setTenantId("tenant-abc");

        // when
        TenantContext.clear();

        // then
        assertThat(TenantContext.getTenantId()).isNull();
    }

    @Test
    void set_overwritesPreviousValue() {
        // given
        TenantContext.setTenantId("first");

        // when
        TenantContext.setTenantId("second");

        // then
        assertThat(TenantContext.getTenantId()).isEqualTo("second");
    }

    @Test
    void tenantId_isIsolatedPerThread() throws InterruptedException {
        // given
        TenantContext.setTenantId("main-thread-tenant");
        String[] otherThreadValue = {null};

        // when — second thread must not see the main thread's value
        Thread thread = new Thread(() -> otherThreadValue[0] = TenantContext.getTenantId());
        thread.start();
        thread.join();

        // then
        assertThat(otherThreadValue[0]).isNull();
        assertThat(TenantContext.getTenantId()).isEqualTo("main-thread-tenant");
    }
}
