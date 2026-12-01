package in.cdac.pkcs11_library.service;

import com.sun.jna.NativeLong;
import com.sun.jna.ptr.NativeLongByReference;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.pkcs11.CK_TOKEN_INFO;
import in.cdac.pkcs11_library.pkcs11.PKCS11Library;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TokenServiceTest {

    @Test
    void doesNotFinalizeAModuleInitializedByAnotherComponent() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_Initialize(null)).thenReturn(new NativeLong(0x191));
        TokenService service = new TokenService(library);

        service.initialize();
        service.finalizeLibrary();

        verify(library).C_Initialize(null);
        verify(library, never()).C_Finalize(any());
    }

    @Test
    void finalizesItsOwnInitializationOnce() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_Initialize(null)).thenReturn(new NativeLong(0));
        when(library.C_Finalize(null)).thenReturn(new NativeLong(0));
        TokenService service = new TokenService(library);

        service.initialize();
        service.initialize();
        service.finalizeLibrary();
        service.finalizeLibrary();

        verify(library, times(1)).C_Initialize(null);
        verify(library, times(1)).C_Finalize(null);
    }

    @Test
    void rejectsFailedInitializationWithoutFinalizingTheModule() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_Initialize(null)).thenReturn(new NativeLong(6));
        TokenService service = new TokenService(library);

        assertThatThrownBy(service::initialize)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("PKCS#11 initialization failed: 0x00000006");
        service.finalizeLibrary();

        verify(library, never()).C_Finalize(any());
    }

    @Test
    void respectsUpdatedSlotCountWhenTheTokenListShrinks() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_GetSlotList(eq((byte) 1), isNull(), any(NativeLongByReference.class)))
                .thenAnswer(invocation -> {
                    NativeLongByReference count = invocation.getArgument(2);
                    count.setValue(new NativeLong(2));
                    return new NativeLong(0);
                });
        when(library.C_GetSlotList(eq((byte) 1), any(NativeLong[].class), any(NativeLongByReference.class)))
                .thenAnswer(invocation -> {
                    NativeLong[] slots = invocation.getArgument(1);
                    slots[0] = new NativeLong(52481);
                    NativeLongByReference count = invocation.getArgument(2);
                    count.setValue(new NativeLong(1));
                    return new NativeLong(0);
                });
        prepareTokenInfo(library);

        List<TokenInfo> tokens = new TokenService(library).getSlots();

        assertThat(tokens).hasSize(1);
        assertThat(tokens.get(0).getSlotId()).isEqualTo(52481);
        verify(library, times(1)).C_GetTokenInfo(any(NativeLong.class), any(CK_TOKEN_INFO.class));
    }

    @Test
    void preservesUnsigned32BitSlotIdsInTheApi() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_GetSlotList(eq((byte) 1), isNull(), any(NativeLongByReference.class)))
                .thenAnswer(invocation -> {
                    NativeLongByReference count = invocation.getArgument(2);
                    count.setValue(new NativeLong(1));
                    return new NativeLong(0);
                });
        when(library.C_GetSlotList(eq((byte) 1), any(NativeLong[].class), any(NativeLongByReference.class)))
                .thenAnswer(invocation -> {
                    NativeLong[] slots = invocation.getArgument(1);
                    slots[0] = new NativeLong(NativeLong.SIZE == 4 ? -2 : 0xFFFF_FFFEL);
                    return new NativeLong(0);
                });
        prepareTokenInfo(library);

        List<TokenInfo> tokens = new TokenService(library).getSlots();

        assertThat(tokens).hasSize(1);
        assertThat(tokens.get(0).getSlotId()).isEqualTo(0xFFFF_FFFEL);
    }

    private static void prepareTokenInfo(PKCS11Library library) {
        when(library.C_GetTokenInfo(any(NativeLong.class), any(CK_TOKEN_INFO.class)))
                .thenAnswer(invocation -> {
                    CK_TOKEN_INFO info = invocation.getArgument(1);
                    byte[] label = "Test Token".getBytes(StandardCharsets.UTF_8);
                    System.arraycopy(label, 0, info.label, 0, label.length);
                    info.write();
                    return new NativeLong(0);
                });
    }
}
