package in.cdac.pkcs11_library.dto;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LoginRequestTest {

    @Test
    void excludesPinFromRequestLogging() {
        LoginRequest request = new LoginRequest();
        request.setSlotId(123);
        request.setDllPath("vendor-pkcs11.dll");
        request.setPin("test-pin-do-not-log");

        assertThat(request.toString())
                .contains("slotId=123", "dllPath=vendor-pkcs11.dll")
                .doesNotContain("test-pin-do-not-log", "pin=");
    }
}
