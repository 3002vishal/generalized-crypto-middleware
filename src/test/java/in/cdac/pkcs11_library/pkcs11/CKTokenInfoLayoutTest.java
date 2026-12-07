package in.cdac.pkcs11_library.pkcs11;

import com.sun.jna.NativeLong;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CKTokenInfoLayoutTest {
    @Test
    void matchesNativeCUnsignedLongLayoutIncludingWindows64() {
        Layout token = new Layout();
        assertEquals(96, token.offset("flags"));
        assertEquals(96 + 11 * NativeLong.SIZE, token.offset("hardwareVersion"));
        assertEquals(96 + 11 * NativeLong.SIZE + 4, token.offset("utcTime"));
        assertEquals(NativeLong.SIZE == 4 ? 160 : 208, token.size());

        // Simulate a vendor writing metadata using its C ABI, then read through JNA.
        token.getPointer().setNativeLong(96, new NativeLong(0x1234));
        token.getPointer().setByte(token.offset("hardwareVersion"), (byte) 7);
        token.read();
        assertEquals(0x1234, token.flags.longValue());
        assertEquals(7, token.hardwareVersion.major);
    }

    public static class Layout extends CK_TOKEN_INFO {
        int offset(String field) {
            return fieldOffset(field);
        }
    }
}
