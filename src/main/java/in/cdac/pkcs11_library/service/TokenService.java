package in.cdac.pkcs11_library.service;

import com.sun.jna.NativeLong;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.ptr.NativeLongByReference;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.pkcs11.CK_TOKEN_INFO;
import in.cdac.pkcs11_library.pkcs11.PKCS11Library;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** A process-lifetime handle to a vendor library, shared with SunPKCS11. */
public class TokenService {
    private static final long CKR_OK = 0;
    private static final long CKR_CRYPTOKI_ALREADY_INITIALIZED = 0x191;
    private static final long CKR_BUFFER_TOO_SMALL = 0x150;
    private static final int MAX_SLOTS = 1024;
    private final PKCS11Library pkcs11;
    private boolean initialized;

    public TokenService(String dllPath) {
        this(PKCS11Library.load(dllPath));
    }

    TokenService(PKCS11Library pkcs11) {
        this.pkcs11 = pkcs11;
    }

    public synchronized void initialize() {
        if (initialized) {
            return;
        }
        InitializeArguments arguments = new InitializeArguments();
        arguments.write();
        long result = pkcs11.C_Initialize(arguments.getPointer()).longValue();
        if (result != CKR_OK && result != CKR_CRYPTOKI_ALREADY_INITIALIZED) {
            throw failure("initialize", result);
        }
        initialized = true;
        // Do not call C_Finalize after scanning. The same native module can be in
        // use by a SunPKCS11 provider; finalization would invalidate its sessions.
    }

    public synchronized List<TokenInfo> getSlots() {
        initialize();
        NativeLong[] slots = readSlotList();
        List<TokenInfo> tokens = new ArrayList<>();
        for (NativeLong slot : slots) {
            CK_TOKEN_INFO info = new CK_TOKEN_INFO();
            long result = pkcs11.C_GetTokenInfo(slot, info).longValue();
            if (result != CKR_OK) {
                // Hot-unplug between listing the slot and reading its metadata.
                continue;
            }
            info.read();
            long slotId = NativeLong.SIZE == Integer.BYTES
                    ? Integer.toUnsignedLong(slot.intValue()) : slot.longValue();
            tokens.add(new TokenInfo(slotId, decode(info.label),
                    decode(info.manufacturerID), decode(info.model), decode(info.serialNumber)));
        }
        return tokens;
    }

    private NativeLong[] readSlotList() {
        // A token can be plugged in between the two C_GetSlotList calls.
        for (int attempt = 0; attempt < 3; attempt++) {
            NativeLongByReference count = new NativeLongByReference();
            long result = pkcs11.C_GetSlotList((byte) 1, null, count).longValue();
            if (result != CKR_OK) {
                throw failure("list token slots", result);
            }
            int capacity = checkedCount(count.getValue().longValue());
            if (capacity == 0) {
                return new NativeLong[0];
            }
            NativeLong[] slots = new NativeLong[capacity];
            result = pkcs11.C_GetSlotList((byte) 1, slots, count).longValue();
            if (result == CKR_BUFFER_TOO_SMALL) {
                continue;
            }
            if (result != CKR_OK) {
                throw failure("read token slots", result);
            }
            int actualCount = checkedCount(count.getValue().longValue());
            if (actualCount > capacity) {
                throw new IllegalStateException("The token driver returned an invalid slot count.");
            }
            return java.util.Arrays.copyOf(slots, actualCount);
        }
        throw new IllegalStateException("Connected tokens changed while scanning. Refresh and try again.");
    }

    private int checkedCount(long count) {
        if (count < 0 || count > MAX_SLOTS) {
            throw new IllegalStateException("The token driver returned an invalid slot count.");
        }
        return (int) count;
    }

    private static String decode(byte[] value) {
        return new String(value, StandardCharsets.UTF_8).replace("\u0000", "").strip();
    }

    private static IllegalStateException failure(String operation, long result) {
        return new IllegalStateException("Unable to " + operation
                + " (PKCS#11 code 0x" + Long.toHexString(result) + ").");
    }

    @Structure.FieldOrder({"createMutex", "destroyMutex", "lockMutex", "unlockMutex", "flags", "reserved"})
    public static class InitializeArguments extends Structure {
        public Pointer createMutex;
        public Pointer destroyMutex;
        public Pointer lockMutex;
        public Pointer unlockMutex;
        public NativeLong flags = new NativeLong(2); // CKF_OS_LOCKING_OK
        public Pointer reserved;
    }
}
