package in.cdac.pkcs11_library.controller;

import in.cdac.pkcs11_library.dto.SmimeRequest;
import in.cdac.pkcs11_library.service.SmimeService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class SmimeController {

    private static final Logger log = LoggerFactory.getLogger(SmimeController.class);

    private final SmimeService smimeService;

    public SmimeController(SmimeService smimeService) {
        this.smimeService = smimeService;
    }

    @PostMapping("/sign-smime")
    public ResponseEntity<?> signSmime(@RequestBody SmimeRequest request) {

        try {
            String signedMime = smimeService.sign(request);

            return ResponseEntity.ok(
                    Map.of("success", true, "signedMime", signedMime));

        } catch (IllegalArgumentException e) {

            return ResponseEntity
                    .status(HttpStatus.BAD_REQUEST)
                    .body(Map.of("success", false, "error", e.getMessage()));

        } catch (IllegalStateException e) {

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("success", false, "error", e.getMessage()));

        } catch (Exception e) {

            // Log the kind of error only, never the mail or anything secret.
            log.error("S/MIME signing failed: {}", e.toString());

            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("success", false,
                            "error", "Signing failed on the token."));
        }
    }
}