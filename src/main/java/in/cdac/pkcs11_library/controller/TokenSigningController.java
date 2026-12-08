package in.cdac.pkcs11_library.controller;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import in.cdac.pkcs11_library.dto.TokenSigningDtos.*;
import in.cdac.pkcs11_library.model.PdfSignaturePlacement;
import in.cdac.pkcs11_library.model.SignatureAppearance;
import in.cdac.pkcs11_library.service.BridgeMetadata;
import in.cdac.pkcs11_library.service.BridgeMetadata.BridgeIdentity;
import in.cdac.pkcs11_library.service.TokenPdfSigningService;
import in.cdac.pkcs11_library.service.TokenSigningException;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.util.List;

@RestController
@RequestMapping("/api/token-signing")
public class TokenSigningController {
    private final TokenPdfSigningService service;
    private final BridgeMetadata metadata;
    private final ObjectMapper json;

    public TokenSigningController(TokenPdfSigningService service, BridgeMetadata metadata, ObjectMapper json) {
        this.service = service;
        this.metadata = metadata;
        this.json = json;
    }

    @GetMapping("/health")
    public BridgeIdentity health() { return metadata.identity(); }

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
                                       @RequestParam(required = false) String placements,
                                       @RequestParam(required = false) MultipartFile signatureImage,
                                       @RequestParam(defaultValue = "true") boolean showDetails,
                                       @RequestParam(required = false) Integer pageNumber,
                                       @RequestParam(required = false) Double percentX,
                                       @RequestParam(required = false) Double percentY,
                                       @RequestParam(required = false) Double percentWidth,
                                       @RequestParam(required = false) Double percentHeight) throws IOException {
        try {
            if (pdfDocument.isEmpty() || pdfDocument.getSize() > 20L * 1024 * 1024) {
                throw new TokenSigningException(pdfDocument.isEmpty() ? HttpStatus.BAD_REQUEST : HttpStatus.PAYLOAD_TOO_LARGE,
                        "Choose a PDF of 20 MiB or less.");
            }
            if (signatureImage != null && signatureImage.getSize() > 2L * 1024 * 1024) {
                throw new TokenSigningException(HttpStatus.PAYLOAD_TOO_LARGE, "The signature image must be 2 MiB or less.");
            }
            List<PdfSignaturePlacement> selected = parsePlacements(placements, pageNumber, percentX, percentY, percentWidth, percentHeight);
            byte[] image = signatureImage == null ? null : signatureImage.getBytes();
            if (image != null && image.length == 0) throw new IllegalArgumentException("The signature image is empty.");
            byte[] signed = service.sign(origin, sessionId, alias, pdfDocument.getBytes(),
                    selected, new SignatureAppearance(image, showDetails));
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_PDF)
                    .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.attachment().filename("Signed_Document.pdf").build().toString())
                    .body(signed);
        } finally {
            // Also release an owned session when parsing or upload validation fails.
            // A missing/foreign secret cannot cancel another caller's session.
            try { service.logout(origin, sessionId); } catch (TokenSigningException ignored) { }
        }
    }

    private List<PdfSignaturePlacement> parsePlacements(String value, Integer page, Double x, Double y,
                                                       Double width, Double height) {
        List<PdfSignaturePlacement> selected;
        if (value != null) {
            if (value.length() > 65536) throw new IllegalArgumentException("The signature placement list is too large.");
            try {
                selected = json.readValue(value, new TypeReference<List<PdfSignaturePlacement>>() { });
            } catch (IOException invalid) {
                throw new IllegalArgumentException("The signature placement list is invalid.");
            }
        } else {
            if (page == null || x == null || y == null || width == null || height == null) {
                throw new IllegalArgumentException("Choose a signature placement.");
            }
            selected = List.of(new PdfSignaturePlacement(page, x, y, width, height));
        }
        if (selected == null || selected.isEmpty() || selected.size() > 100) {
            throw new IllegalArgumentException("Choose between 1 and 100 signature placements.");
        }
        for (PdfSignaturePlacement placement : selected) {
            if (placement == null) throw new IllegalArgumentException("The signature placement list is invalid.");
            placement.validate();
        }
        return selected;
    }

    @DeleteMapping("/sessions/current")
    public ResponseEntity<Void> logout(@RequestHeader(HttpHeaders.ORIGIN) String origin,
                                       @RequestHeader("X-Bridge-Session") String sessionId) {
        service.logout(origin, sessionId);
        return ResponseEntity.noContent().build();
    }
}
