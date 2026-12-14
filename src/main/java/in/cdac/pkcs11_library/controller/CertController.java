package in.cdac.pkcs11_library.controller;
import in.cdac.pkcs11_library.dto.CertInfo;
import in.cdac.pkcs11_library.service.CertService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class CertController {

    private final CertService certService;

    public CertController(CertService certService) {
        this.certService = certService;
    }

    @GetMapping("/certs")
    public ResponseEntity<?> certs(
            @RequestParam(required = false) String from) {

        try {
            List<CertInfo> certs = certService.listCertificates(from);

            return ResponseEntity.ok(
                    Map.of("success", true, "certs", certs));

        } catch (IllegalStateException e) {

            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("success", false, "error", e.getMessage()));

        } catch (Exception e) {

            return ResponseEntity
                    .status(HttpStatus.INTERNAL_SERVER_ERROR)
                    .body(Map.of("success", false,
                            "error", "Could not read the certificates from the token."));
        }
    }
}