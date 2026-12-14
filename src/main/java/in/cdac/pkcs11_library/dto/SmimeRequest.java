package in.cdac.pkcs11_library.dto;

/** What the OX plugin sends to have a mail signed. */
public record SmimeRequest(
        String alias,
        String from,
        String to,
        String cc,
        String bcc,
        String subject,
        String mime
) {
}