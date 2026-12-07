package in.cdac.pkcs11_library.service;

import org.springframework.http.HttpStatus;

public class TokenSigningException extends RuntimeException {
    private final HttpStatus status;

    public TokenSigningException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus getStatus() { return status; }
}
