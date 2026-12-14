package in.cdac.pkcs11_library.dto;

import lombok.Data;

/** Asks for the certificates of one token, before any PIN is entered. */
@Data
public class TokenCertsRequest {
    private long slotId;
    private String dllPath;
    /** Sender address, used to mark the certificates that belong to it. */
    private String from;
}