package in.cdac.pkcs11_library.service;

import com.sun.jna.Native;
import com.sun.jna.NativeLong;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.NativeLongByReference;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.pkcs11.CK_TOKEN_INFO;
import in.cdac.pkcs11_library.pkcs11.PKCS11Library;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class TokenServiceTest {
    @Test
    void acceptsExistingInitializationAndNeverFinalizesSharedLibrary() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_Initialize(any())).thenAnswer(call -> {
            Pointer arguments = call.getArgument(0);
            assertEquals(2, arguments.getNativeLong(4L * Native.POINTER_SIZE).longValue());
            return new NativeLong(0x191);
        });
        when(library.C_GetSlotList(eq((byte) 1), nullable(NativeLong[].class), any()))
                .thenAnswer(call -> {
                    ((NativeLongByReference) call.getArgument(2)).setValue(new NativeLong(0));
                    return new NativeLong(0);
                });
        TokenService service = new TokenService(library);
        service.initialize();
        assertEquals(List.of(), service.getSlots());
        assertEquals(List.of(), service.getSlots());
        verify(library, times(1)).C_Initialize(any());
        verify(library, never()).C_Finalize(any());
    }

    @Test
    void usesActualSecondSlotCountAfterHotUnplugAndDecodesUtf8() {
        PKCS11Library library = initializedLibrary();
        when(library.C_GetSlotList(eq((byte) 1), nullable(NativeLong[].class), any()))
                .thenAnswer(call -> {
                    NativeLong[] slots = call.getArgument(1);
                    NativeLongByReference count = call.getArgument(2);
                    count.setValue(new NativeLong(slots == null ? 2 : 1));
                    if (slots != null) {
                        slots[0] = new NativeLong(19);
                    }
                    return new NativeLong(0);
                });
        writeTokenMetadata(library);
        List<TokenInfo> tokens = new TokenService(library).getSlots();
        assertEquals(1, tokens.size());
        assertEquals(19, tokens.get(0).getSlotId());
        assertEquals("Tést token", tokens.get(0).getLabel());
        assertEquals("12345", tokens.get(0).getSerialNumber());
        verify(library, times(1)).C_GetTokenInfo(any(), any());
    }

    @Test
    void retriesWhenTokenInsertionMakesSlotBufferTooSmall() {
        PKCS11Library library = initializedLibrary();
        AtomicInteger fills = new AtomicInteger();
        when(library.C_GetSlotList(eq((byte) 1), nullable(NativeLong[].class), any()))
                .thenAnswer(call -> {
                    NativeLong[] slots = call.getArgument(1);
                    NativeLongByReference count = call.getArgument(2);
                    if (slots == null) {
                        count.setValue(new NativeLong(fills.get() == 0 ? 1 : 2));
                        return new NativeLong(0);
                    }
                    if (fills.getAndIncrement() == 0) {
                        count.setValue(new NativeLong(2));
                        return new NativeLong(0x150);
                    }
                    slots[0] = new NativeLong(19);
                    slots[1] = new NativeLong(20);
                    count.setValue(new NativeLong(2));
                    return new NativeLong(0);
                });
        writeTokenMetadata(library);
        assertEquals(2, new TokenService(library).getSlots().size());
        assertEquals(2, fills.get());
    }

    @Test
    void rejectsUnboundedSlotCountFromBrokenDriver() {
        PKCS11Library library = initializedLibrary();
        when(library.C_GetSlotList(eq((byte) 1), nullable(NativeLong[].class), any()))
                .thenAnswer(call -> {
                    ((NativeLongByReference) call.getArgument(2)).setValue(new NativeLong(100_000));
                    return new NativeLong(0);
                });
        assertThrows(IllegalStateException.class, () -> new TokenService(library).getSlots());
        verify(library, never()).C_GetTokenInfo(any(), any());
    }

    private static PKCS11Library initializedLibrary() {
        PKCS11Library library = mock(PKCS11Library.class);
        when(library.C_Initialize(any())).thenReturn(new NativeLong(0));
        return library;
    }

    private static void writeTokenMetadata(PKCS11Library library) {
        when(library.C_GetTokenInfo(any(), any())).thenAnswer(call -> {
            CK_TOKEN_INFO info = call.getArgument(1);
            byte[] label = " Tést token ".getBytes(StandardCharsets.UTF_8);
            System.arraycopy(label, 0, info.label, 0, label.length);
            byte[] serial = "12345".getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(serial, 0, info.serialNumber, 0, serial.length);
            info.write();
            return new NativeLong(0);
        });
    }
}
