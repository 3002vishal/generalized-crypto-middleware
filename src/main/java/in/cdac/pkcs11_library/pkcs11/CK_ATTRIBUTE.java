package in.cdac.pkcs11_library.pkcs11;

import com.sun.jna.NativeLong;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;

import java.util.List;

/**
 * PKCS#11 CK_ATTRIBUTE: { type, pValue, ulValueLen }.
 * The PKCS#11 header for Windows packs structures to 1 byte (no padding between fields),
 * so the fields are laid out one after the other. CK_ULONG is 32 bits on Windows (NativeLong).
 */
public class CK_ATTRIBUTE extends Structure {

    public NativeLong type = new NativeLong();
    public Pointer pValue;
    public NativeLong ulValueLen = new NativeLong();

    public CK_ATTRIBUTE() {
        super(ALIGN_NONE);
    }

    @Override
    protected List<String> getFieldOrder() {
        return List.of("type", "pValue", "ulValueLen");
    }
}