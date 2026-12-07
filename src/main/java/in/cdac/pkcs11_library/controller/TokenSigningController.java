package in.cdac.pkcs11_library.controller;

import in.cdac.pkcs11_library.dto.TokenSigningDtos.*;
import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import in.cdac.pkcs11_library.service.TokenPdfSigningService;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.Map;

@RestController
@RequestMapping("/api/token-signing")
public class TokenSigningController {
    private final TokenPdfSigningService service;

    public TokenSigningController(TokenPdfSigningService service) { this.service = service; }

    @GetMapping("/health")
    public Map<String, String> health() { return Map.of("status", "ready"); }

    @GetMapping("/tokens")
    public TokensResponse tokens(@RequestHeader(HttpHeaders.ORIGIN) String origin) {
        return service.tokens(origin);
    }

    @PostMapping(value = "/sessions", consumes = MediaType.APPLICATION_JSON_VALUE)
    public LoginResponse login(@RequestHeader(HttpHeaders.ORIGIN) String origin, @RequestBody LoginRequest request) {
        return service.login(origin, request);
    }

    @PostMapping(value = "/sign", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<byte[]> sign(@RequestHeader(HttpHeaders.ORIGIN) String origin,
                                       @RequestHeader("X-Bridge-Session") String sessionId,
                                       @RequestParam String alias,
                                       @RequestParam MultipartFile pdfDocument,
                                       @RequestParam int pageNumber,
                                       @RequestParam double percentX,
                                       @RequestParam double percentY,
                                       @RequestParam double percentWidth,
                                       @RequestParam double percentHeight) throws IOException {
        byte[] signed = service.sign(origin, sessionId, alias, pdfDocument.getBytes(),
                new PdfSignaturePlacement(pageNumber, percentX, percentY, percentWidth, percentHeight));
        return ResponseEntity.ok().contentType(MediaType.APPLICATION_PDF)
                .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename("Signed_Document.pdf").build().toString())
                .body(signed);
    }

    @DeleteMapping("/sessions/current")
    public ResponseEntity<Void> logout(@RequestHeader(HttpHeaders.ORIGIN) String origin,
                                       @RequestHeader("X-Bridge-Session") String sessionId) {
        service.logout(origin, sessionId);
        return ResponseEntity.noContent().build();
    }
}
