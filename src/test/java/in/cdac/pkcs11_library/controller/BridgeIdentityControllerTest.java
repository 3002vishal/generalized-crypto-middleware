package in.cdac.pkcs11_library.controller;

import in.cdac.pkcs11_library.config.TokenSigningWebConfiguration;
import in.cdac.pkcs11_library.service.BridgeMetadata;
import in.cdac.pkcs11_library.service.TokenPdfSigningService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.aMapWithSize;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@WebMvcTest({BridgeIdentityController.class, TokenSigningController.class})
@Import({TokenSigningWebConfiguration.class, BridgeMetadata.class})
class BridgeIdentityControllerTest {
    @Autowired MockMvc mvc;
    @Autowired BridgeMetadata metadata;
    @MockitoBean TokenPdfSigningService signingService;

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "127.0.0.1", "::1", "[::1]"})
    void desktopCanReadOnlyNonSensitiveIdentityWithoutWebsiteCredentials(String host) throws Exception {
        mvc.perform(get("/bridge/identity").with(request -> { request.setServerName(host); return request; }))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", aMapWithSize(5)))
                .andExpect(jsonPath("$.application").value("cdac-token-bridge"))
                .andExpect(jsonPath("$.version").value("0.2.0"))
                .andExpect(jsonPath("$.apiVersion").value(2))
                .andExpect(jsonPath("$.status").value("ready"))
                .andExpect(jsonPath("$.instanceId").value(metadata.identity().instanceId()))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        assertThat(UUID.fromString(metadata.identity().instanceId())).isNotNull();
        verifyNoInteractions(signingService);
    }

    @Test
    void browserHealthAndDesktopIdentityReferToTheSameRunningInstance() throws Exception {
        String desktopIdentity = mvc.perform(get("/bridge/identity"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        mvc.perform(get("/api/token-signing/health")
                        .header(HttpHeaders.ORIGIN, "http://localhost:3000")
                        .header("X-Bridge-Request", "token-signing"))
                .andExpect(status().isOk())
                .andExpect(content().json(desktopIdentity));
        verifyNoInteractions(signingService);
    }

    @Test
    void identityRejectsRebindingHostnameWithoutTouchingHardware() throws Exception {
        mvc.perform(get("/bridge/identity")
                        .with(request -> { request.setServerName("rebound.attacker.example"); return request; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("The bridge identity is available only through a loopback hostname."))
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        verifyNoInteractions(signingService);
    }

    @Test
    void identityDoesNotGrantCorsAccessEvenToAnAllowedSigningWebsite() throws Exception {
        mvc.perform(get("/bridge/identity").header(HttpHeaders.ORIGIN, "http://localhost:3000"))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        mvc.perform(options("/bridge/identity")
                        .header(HttpHeaders.ORIGIN, "http://localhost:3000")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        verifyNoInteractions(signingService);
    }

    @Test
    void publicIdentityDoesNotMakeBrowserSigningEndpointsPublic() throws Exception {
        mvc.perform(get("/api/token-signing/health"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").exists());
        mvc.perform(get("/api/token-signing/tokens"))
                .andExpect(status().isForbidden());
        verifyNoInteractions(signingService);
    }
}
