package in.cdac.pkcs11_library.pkcs11;

import com.sun.jna.NativeLong;
import com.sun.jna.ptr.NativeLongByReference;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PKCS11NativeMappingTest {

    @Test
    void tokenInfoMatchesNativeCLayout() throws Exception {
        TokenInfoLayout info = new TokenInfoLayout();
        List<String> nativeLongFields = List.of(
                "flags", "ulMaxSessionCount", "ulSessionCount", "ulMaxRwSessionCount",
                "ulRwSessionCount", "ulMaxPinLen", "ulMinPinLen", "ulTotalPublicMemory",
                "ulFreePublicMemory", "ulTotalPrivateMemory", "ulFreePrivateMemory");

        assertThat(info.offsetOf("label")).isZero();
        assertThat(info.offsetOf("manufacturerID")).isEqualTo(32);
        assertThat(info.offsetOf("model")).isEqualTo(64);
        assertThat(info.offsetOf("serialNumber")).isEqualTo(80);

        for (int index = 0; index < nativeLongFields.size(); index++) {
            String field = nativeLongFields.get(index);
            assertThat(CK_TOKEN_INFO.class.getField(field).getType()).isEqualTo(NativeLong.class);
            assertThat(info.offsetOf(field)).as(field).isEqualTo(96 + index * NativeLong.SIZE);
        }

        int hardwareOffset = 96 + nativeLongFields.size() * NativeLong.SIZE;
        assertThat(new CK_VERSION().size()).isEqualTo(2);
        assertThat(info.offsetOf("hardwareVersion")).isEqualTo(hardwareOffset);
        assertThat(info.offsetOf("firmwareVersion")).isEqualTo(hardwareOffset + 2);
        assertThat(info.offsetOf("utcTime")).isEqualTo(hardwareOffset + 4);

        int unalignedSize = hardwareOffset + 4 + 16;
        int expectedSize = (unalignedSize + NativeLong.SIZE - 1) / NativeLong.SIZE * NativeLong.SIZE;
        assertThat(info.size()).isEqualTo(expectedSize);
    }

    @Test
    void slotListUsesOneByteBooleanAndNativeLongHandles() throws Exception {
        Method slotList = PKCS11Library.class.getMethod("C_GetSlotList",
                byte.class, NativeLong[].class, NativeLongByReference.class);

        assertThat(slotList.getReturnType()).isEqualTo(NativeLong.class);
        assertThat(PKCS11Library.class.getMethod("C_GetTokenInfo", NativeLong.class, CK_TOKEN_INFO.class)
                .getReturnType()).isEqualTo(NativeLong.class);
    }

    public static class TokenInfoLayout extends CK_TOKEN_INFO {

        int offsetOf(String name) {
            return fieldOffset(name);
        }
    }
}
