package in.cdac.pkcs11_library.controller;

import in.cdac.pkcs11_library.config.TokenSigningWebConfiguration;
import in.cdac.pkcs11_library.dto.TokenSigningDtos.ConnectedToken;
import in.cdac.pkcs11_library.dto.TokenSigningDtos.LoginResponse;
import in.cdac.pkcs11_library.dto.TokenSigningDtos.TokensResponse;
import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import in.cdac.pkcs11_library.model.SignatureAppearance;
import in.cdac.pkcs11_library.service.BridgeMetadata;
import in.cdac.pkcs11_library.service.TokenPdfSigningService;
import in.cdac.pkcs11_library.service.TokenSigningException;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.AdditionalMatchers.aryEq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(TokenSigningController.class)
@Import({TokenSigningWebConfiguration.class, TokenSigningErrorHandler.class, BridgeMetadata.class})
class TokenSigningControllerTest {
    private static final String ORIGIN = "http://localhost:3000";
    private static final String API = "/api/token-signing";

    @Autowired
    MockMvc mvc;

    @MockitoBean
    TokenPdfSigningService signingService;

    @Test
    void authorizedHealthRequestHasCorsAndNoStoreHeaders() throws Exception {
        mvc.perform(authorize(get(API + "/health")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ready"))
                .andExpect(jsonPath("$.application").value("cdac-token-bridge"))
                .andExpect(jsonPath("$.version").value("0.2.0"))
                .andExpect(jsonPath("$.apiVersion").value(2))
                .andExpect(jsonPath("$.instanceId").isString())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"));
        verifyNoInteractions(signingService);
    }

    @Test
    void missingOriginCannotAccessBridgeEvenWithCustomHeader() throws Exception {
        mvc.perform(get(API + "/tokens").header("X-Bridge-Request", "token-signing"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").value("This website is not authorized to use the local token bridge."));
        verifyNoInteractions(signingService);
    }

    @Test
    void hostileOriginCannotSubmitSimplePostWithoutPreflight() throws Exception {
        mvc.perform(post(API + "/sessions")
                        .header(HttpHeaders.ORIGIN, "https://untrusted.example")
                        .contentType(MediaType.TEXT_PLAIN)
                        .content("tokenId=forged&pin=1234"))
                .andExpect(status().isForbidden());
        verifyNoInteractions(signingService);
    }

    @Test
    void allowedOriginMustAlsoSupplyExactCustomHeader() throws Exception {
        mvc.perform(post(API + "/sessions").header(HttpHeaders.ORIGIN, ORIGIN)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"tokenId\":\"token-1\",\"pin\":\"1234\"}"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").exists());
        mvc.perform(get(API + "/tokens").header(HttpHeaders.ORIGIN, ORIGIN)
                        .header("X-Bridge-Request", "incorrect"))
                .andExpect(status().isForbidden());
        verifyNoInteractions(signingService);
    }

    @Test
    void exactAllowedOriginCanPreflightCustomHeaders() throws Exception {
        mvc.perform(options(API + "/sign")
                        .header(HttpHeaders.ORIGIN, ORIGIN)
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "content-type,x-bridge-request,x-bridge-session"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, ORIGIN))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, containsString("x-bridge-session")));
        verifyNoInteractions(signingService);
    }

    @Test
    void similarLookingOriginCannotPreflight() throws Exception {
        mvc.perform(options(API + "/sign")
                        .header(HttpHeaders.ORIGIN, "http://localhost:3000.attacker.example")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "x-bridge-request"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        verifyNoInteractions(signingService);
    }

    @Test
    void rebindingHostnameIsRejectedEvenWithAuthorizedOrigin() throws Exception {
        mvc.perform(authorize(get(API + "/tokens"))
                        .header(HttpHeaders.HOST, "rebound.attacker.example:8080")
                        .with(request -> { request.setServerName("rebound.attacker.example"); return request; }))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error").exists());
        verifyNoInteractions(signingService);
    }

    @Test
    void discoveryReturnsOpaqueTokenIdsAndNoNativeLibraryPaths() throws Exception {
        when(signingService.tokens(ORIGIN)).thenReturn(new TokensResponse(List.of(
                new ConnectedToken("opaque-token-id", "Signing token", "Vendor", "Model", "SERIAL-1", "SafeSign"))));
        mvc.perform(authorize(get(API + "/tokens")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokens[0].id").value("opaque-token-id"))
                .andExpect(jsonPath("$.tokens[0].label").value("Signing token"))
                .andExpect(jsonPath("$.tokens[0].vendorName").value("SafeSign"))
                .andExpect(jsonPath("$.tokens[0].dllPath").doesNotExist())
                .andExpect(jsonPath("$.tokens[0].vendor").doesNotExist());
        verify(signingService).tokens(ORIGIN);
    }

    @Test
    void loginDeserializesPinAndReturnsSessionWithoutEchoingPin() throws Exception {
        when(signingService.login(eq(ORIGIN), any())).thenReturn(new LoginResponse("session-1", List.of()));
        mvc.perform(authorize(post(API + "/sessions"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"tokenId\":\"opaque-token-id\",\"pin\":\"1234\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.sessionId").value("session-1"))
                .andExpect(jsonPath("$.pin").doesNotExist())
                .andExpect(content().string(not(containsString("1234"))));
        verify(signingService).login(eq(ORIGIN), org.mockito.ArgumentMatchers.argThat(request ->
                "opaque-token-id".equals(request.tokenId()) && java.util.Arrays.equals("1234".toCharArray(), request.pin())));
    }

    @Test
    void multipartSigningPassesExactBytesPlacementAndSessionThenReturnsPdfDownload() throws Exception {
        byte[] source = "%PDF-1.7\nsource".getBytes(StandardCharsets.US_ASCII);
        byte[] signed = "%PDF-1.7\nsigned".getBytes(StandardCharsets.US_ASCII);
        PdfSignaturePlacement placement = new PdfSignaturePlacement(2, .1, .2, .3, .15);
        when(signingService.sign(eq(ORIGIN), eq("session-1"), eq("signing-alias"), aryEq(source), eq(List.of(placement)), any(SignatureAppearance.class)))
                .thenReturn(signed);
        mvc.perform(authorize(signRequest(source)))
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_PDF))
                .andExpect(content().bytes(signed))
                .andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"Signed_Document.pdf\""))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, containsString("Content-Disposition")))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));
        verify(signingService).sign(eq(ORIGIN), eq("session-1"), eq("signing-alias"), aryEq(source), eq(List.of(placement)), eq(SignatureAppearance.defaultAppearance()));
    }

    @Test
    void invalidNumericPlacementReturnsSafeJsonWithoutCallingToken() throws Exception {
        mvc.perform(authorize(signRequest(new byte[] { 1 }))
                        .with(request -> { request.setParameter("percentX", "invalid-secret-value"); return request; }))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("The signing request is incomplete or invalid. Refresh the token list and try again."))
                .andExpect(content().string(not(containsString("invalid-secret-value"))));
        verifyNoInteractions(signingService);
    }

    @Test
    void sessionFailureIsReturnedAsJsonWithItsSpecificStatus() throws Exception {
        when(signingService.sign(eq(ORIGIN), eq("session-1"), eq("signing-alias"), any(), any(List.class), any(SignatureAppearance.class)))
                .thenThrow(new TokenSigningException(HttpStatus.UNAUTHORIZED, "The signing session expired."));
        mvc.perform(authorize(signRequest(new byte[] { 1 })))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.error").value("The signing session expired."))
                .andExpect(jsonPath("$.stackTrace").doesNotExist());
    }

    @Test
    void cancellationPassesOriginAndSessionToLogout() throws Exception {
        mvc.perform(authorize(delete(API + "/sessions/current")).header("X-Bridge-Session", "session-1"))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""));
        verify(signingService).logout(ORIGIN, "session-1");
    }

    @Test
    void batchSigningPassesAllPlacementsImageAndAppearanceAsOneJob() throws Exception {
        byte[] pdf = "%PDF-source".getBytes(StandardCharsets.US_ASCII);
        byte[] image = new byte[]{(byte) 137, 80, 78, 71};
        byte[] signed = "%PDF-final".getBytes(StandardCharsets.US_ASCII);
        List<PdfSignaturePlacement> placements = List.of(new PdfSignaturePlacement(0, .1, .2, .3, .15),
                new PdfSignaturePlacement(2, .2, .4, .3, .15));
        when(signingService.sign(eq(ORIGIN), eq("session-1"), eq("key"), aryEq(pdf), eq(placements), any(SignatureAppearance.class)))
                .thenReturn(signed);
        mvc.perform(authorize(multipart(API + "/sign")
                        .file(new MockMultipartFile("pdfDocument", "source.pdf", "application/pdf", pdf))
                        .file(new MockMultipartFile("signatureImage", "handwriting.png", "image/png", image))
                        .param("placements", "[{\"pageNumber\":0,\"percentX\":0.1,\"percentY\":0.2,\"percentWidth\":0.3,\"percentHeight\":0.15},"
                                + "{\"pageNumber\":2,\"percentX\":0.2,\"percentY\":0.4,\"percentWidth\":0.3,\"percentHeight\":0.15}]")
                        .param("showDetails", "false").param("alias", "key").header("X-Bridge-Session", "session-1")))
                .andExpect(status().isOk()).andExpect(content().bytes(signed));
        verify(signingService).sign(eq(ORIGIN), eq("session-1"), eq("key"), aryEq(pdf), eq(placements),
                org.mockito.ArgumentMatchers.argThat(appearance -> !appearance.showDetails() && java.util.Arrays.equals(image, appearance.imageBytes())));
        verify(signingService).logout(ORIGIN, "session-1");
    }

    @Test
    void invalidBatchJsonReleasesSessionWithoutSigningOrEchoingPayload() throws Exception {
        mvc.perform(authorize(multipart(API + "/sign")
                        .file(new MockMultipartFile("pdfDocument", "source.pdf", "application/pdf", new byte[]{1}))
                        .param("placements", "private-invalid-payload").param("alias", "key")
                        .header("X-Bridge-Session", "session-1")))
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").exists())
                .andExpect(content().string(not(containsString("private-invalid-payload"))));
        verify(signingService).logout(ORIGIN, "session-1");
        org.mockito.Mockito.verify(signingService, org.mockito.Mockito.never()).sign(any(), any(), any(), any(), any(List.class), any(SignatureAppearance.class));
    }

    @Test
    void imageUploadLimitIsEnforcedBeforeSigningAndSessionReleased() throws Exception {
        mvc.perform(authorize(multipart(API + "/sign")
                        .file(new MockMultipartFile("pdfDocument", "source.pdf", "application/pdf", new byte[]{1}))
                        .file(new MockMultipartFile("signatureImage", "image.png", "image/png", new byte[2 * 1024 * 1024 + 1]))
                        .param("placements", "[]").param("alias", "key").header("X-Bridge-Session", "session-1")))
                .andExpect(status().isPayloadTooLarge()).andExpect(jsonPath("$.error").value("The signature image must be 2 MiB or less."));
        verify(signingService).logout(ORIGIN, "session-1");
        org.mockito.Mockito.verify(signingService, org.mockito.Mockito.never()).sign(any(), any(), any(), any(), any(List.class), any(SignatureAppearance.class));
    }

    @Test
    void cancellationRequiresSessionHeader() throws Exception {
        mvc.perform(authorize(delete(API + "/sessions/current")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
        verifyNoInteractions(signingService);
    }

    @Test
    void legacyTokenOperationCannotRunWhilePdfJobOwnsToken() throws Exception {
        when(signingService.hasActiveSession()).thenReturn(true);
        mvc.perform(post("/api/logout"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.error").value("Finish or cancel the PDF signing operation before using another token operation."));
        verify(signingService).hasActiveSession();
    }

    private static MockHttpServletRequestBuilder authorize(MockHttpServletRequestBuilder request) {
        return request.header(HttpHeaders.ORIGIN, ORIGIN).header("X-Bridge-Request", "token-signing");
    }

    private static MockHttpServletRequestBuilder signRequest(byte[] source) {
        return multipart(API + "/sign")
                .file(new MockMultipartFile("pdfDocument", "source.pdf", "application/pdf", source))
                .header("X-Bridge-Session", "session-1")
                .param("alias", "signing-alias")
                .param("pageNumber", "2")
                .param("percentX", "0.1")
                .param("percentY", "0.2")
                .param("percentWidth", "0.3")
                .param("percentHeight", "0.15");
    }
}
