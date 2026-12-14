package in.cdac.pkcs11_library.controller;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

/**
 * Turns a failed login into a clear JSON answer, so the plugin can tell a wrong PIN
 * from a locked token or a missing token. Applies to LoginController only.
 */
@RestControllerAdvice(assignableTypes = LoginController.class)
public class LoginErrorAdvice {

    private static final Logger log = LoggerFactory.getLogger(LoginErrorAdvice.class);

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> unreadable(HttpMessageNotReadableException e) {
        return reply(HttpStatus.BAD_REQUEST, "BAD_REQUEST",
                "The login request is not valid.");
    }

    @ExceptionHandler(RuntimeException.class)
    public ResponseEntity<Map<String, Object>> loginFailed(RuntimeException e) {

        String chain = describe(e);

        // Only the kind of failure is logged, never the PIN.
        log.warn("Login failed: {}", chain);

        String upper = chain.toUpperCase();

        if (upper.contains("CKR_PIN_LOCKED")) {
            return reply(HttpStatus.FORBIDDEN, "PIN_LOCKED",
                    "The PIN is locked. Contact your administrator to unblock the token.");
        }
        if (upper.contains("CKR_PIN_INCORRECT")) {
            return reply(HttpStatus.UNAUTHORIZED, "PIN_INCORRECT",
                    "Incorrect PIN. Check the PIN and try again. "
                            + "Repeated wrong PINs can lock the token.");
        }
        if (upper.contains("CKR_PIN_EXPIRED")) {
            return reply(HttpStatus.FORBIDDEN, "PIN_EXPIRED",
                    "The PIN has expired. Change it with your token software.");
        }
        if (upper.contains("CKR_TOKEN_NOT_PRESENT")
                || upper.contains("CKR_DEVICE_REMOVED")
                || upper.contains("CKR_SLOT_ID_INVALID")) {
            return reply(HttpStatus.NOT_FOUND, "TOKEN_NOT_FOUND",
                    "The token was not found. Reinsert it and try again.");
        }
        if (upper.contains("FAILEDLOGINEXCEPTION")) {
            return reply(HttpStatus.UNAUTHORIZED, "LOGIN_FAILED",
                    "Login failed. The PIN may be incorrect.");
        }
        return reply(HttpStatus.INTERNAL_SERVER_ERROR, "LOGIN_FAILED", "Login failed.");
    }

    private static ResponseEntity<Map<String, Object>> reply(
            HttpStatus status, String code, String message) {
        return ResponseEntity.status(status).body(
                Map.of("success", false, "code", code, "error", message));
    }

    /** Class names and messages along the whole cause chain. */
    private static String describe(Throwable error) {
        StringBuilder sb = new StringBuilder();
        Throwable t = error;
        for (int depth = 0; t != null && depth < 10; depth++) {
            sb.append(t.getClass().getName()).append(' ')
                    .append(t.getMessage()).append(" | ");
            t = t.getCause();
        }
        return sb.toString();
    }
}