package in.cdac.pkcs11_library.dto;

import java.util.List;

/** One signing certificate found on the logged-in token. */
public record CertInfo(
        String alias,
        String name,
        String issuerName,
        String email,
        List<String> emails,
        String validFrom,
        String validTo,
        boolean expired,
        boolean notYetValid,
        boolean matches,
        boolean selfSigned,
        String serialNumber
) {
}