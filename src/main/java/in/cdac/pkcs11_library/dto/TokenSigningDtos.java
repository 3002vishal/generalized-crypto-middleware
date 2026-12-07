package in.cdac.pkcs11_library.dto;

import java.time.Instant;
import java.util.List;

/** Public token-signing API: native driver paths and private keys stay in the bridge. */
public final class TokenSigningDtos {
    private TokenSigningDtos() { }

    public record ConnectedToken(String id, String label, String manufacturer, String model,
                                 String serialNumber, String vendorName) { }

    public record TokensResponse(List<ConnectedToken> tokens) { }

    public record LoginRequest(String tokenId, char[] pin) { }

    public record SigningCertificate(String alias, String commonName, String subject, String issuer,
                                     String serialNumber, Instant notBefore, Instant notAfter,
                                     String algorithm, boolean valid, String reason) { }

    public record LoginResponse(String sessionId, List<SigningCertificate> certificates) { }
}
