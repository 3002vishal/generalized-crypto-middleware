package in.cdac.pkcs11_library.controller;

import in.cdac.pkcs11_library.dto.CertInfo;
import in.cdac.pkcs11_library.dto.TokenCertsRequest;
import in.cdac.pkcs11_library.service.TokenCertPreviewService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * POST /api/token-certs : the certificates of one token, read without a PIN
 * (used to show who will sign before the user types the PIN).
 * POST with a JSON body on purpose: a web page of another origin is stopped by the CORS check.
 */
@RestController
@RequestMapping("/api")
public class TokenCertsController {

    private static final Logger log = LoggerFactory.getLogger(TokenCertsController.class);

    private final TokenCertPreviewService previewService;

    public TokenCertsController(TokenCertPreviewService previewService) {
        this.previewService = previewService;
    }

    @PostMapping("/token-certs")
    public ResponseEntity<?> certs(@RequestBody TokenCertsRequest request) {

        try {
            List<CertInfo> certs = previewService.preview(
                    request.getSlotId(), request.getDllPath(), request.getFrom());

            return ResponseEntity.ok(Map.of("success", true, "certs", certs));

        } catch (IllegalArgumentException e) {

            return ResponseEntity.status(HttpStatus.NOT_FOUND)
                    .body(Map.of("success", false, "error", e.getMessage()));

        } catch (Exception e) {

            log.warn("Reading certificates without PIN failed: {}", describe(e));
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("success", false,
                            "error", "Could not read the certificates from the token."));
        }
    }

    /** Class names and messages along the whole cause chain (the real reason is usually the last one). */
    private static String describe(Throwable error) {
        StringBuilder sb = new StringBuilder();
        Throwable t = error;
        for (int depth = 0; t != null && depth < 10; depth++) {
            sb.append(t.getClass().getName()).append(": ").append(t.getMessage()).append(" | caused by ");
            t = t.getCause();
        }
        return sb.append("end").toString();
    }
}