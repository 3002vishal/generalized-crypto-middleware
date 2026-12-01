package in.cdac.pkcs11_library.dto;

import lombok.Data;
import lombok.ToString;

@Data
public class LoginRequest {
    private long slotId;
    @ToString.Exclude
    private String pin;
    private String dllPath;
}
