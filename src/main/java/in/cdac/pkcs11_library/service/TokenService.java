package in.cdac.pkcs11_library.service;

import com.sun.jna.NativeLong;
import com.sun.jna.ptr.NativeLongByReference;
import in.cdac.pkcs11_library.model.TokenInfo;
import in.cdac.pkcs11_library.pkcs11.CK_TOKEN_INFO;
import in.cdac.pkcs11_library.pkcs11.PKCS11Library;
import org.springframework.stereotype.Service;


import java.util.ArrayList;
import java.util.List;


public class TokenService {

    private final PKCS11Library pkcs11;
    private boolean ownsInitialization;

    public TokenService(String dllPath) {
        this(PKCS11Library.load(dllPath));
    }

    TokenService(PKCS11Library pkcs11) {
        this.pkcs11 = pkcs11;
    }

    public void initialize() {

        if (ownsInitialization) {
            return;
        }

        NativeLong rv = pkcs11.C_Initialize(null);

        System.out.println("Return Value: " + rv.longValue());

        if (rv.longValue() == 0) {
            ownsInitialization = true;
            System.out.println("PKCS#11 Initialized Successfully");
        } else if (rv.longValue() == 0x191) {
            System.out.println("PKCS#11 is already initialized; using the existing module.");
        } else {
            throw new IllegalStateException(
                    "PKCS#11 initialization failed: 0x%08X".formatted(rv.longValue()));
        }
    }

    public void finalizeLibrary() {

        if (!ownsInitialization) {
            return;
        }

        NativeLong rv = pkcs11.C_Finalize(null);

        System.out.println("Finalize Return Value: " + rv.longValue());

        if (rv.longValue() == 0) {
            ownsInitialization = false;
            System.out.println("PKCS#11 Finalized Successfully");
        } else {
            System.out.println("Finalize Failed");
        }
    }

    public List<TokenInfo> getSlots() {

        List<TokenInfo> tokens = new ArrayList<>();
        NativeLongByReference slotCount = new NativeLongByReference();

        NativeLong rv = pkcs11.C_GetSlotList(
                (byte) 1,
                null,
                slotCount);

        if (rv.longValue() != 0) {
            System.out.println("First call failed : " + rv.longValue());
            return new ArrayList<>();
        }

        long count = unsignedNativeLong(slotCount.getValue());

        if (count > Integer.MAX_VALUE || count < 0) {
            throw new IllegalStateException("PKCS#11 returned an invalid slot count: " + count);
        }

        System.out.println("Number of Slots : " + count);

        NativeLong[] slots = new NativeLong[(int) count];

        rv = pkcs11.C_GetSlotList(
                (byte) 1,
                slots,
                slotCount);

        if (rv.longValue() != 0) {
            System.out.println("Second call failed : " + rv.longValue());
            return new ArrayList<>();
        }

        count = unsignedNativeLong(slotCount.getValue());
        if (count > slots.length || count < 0) {
            throw new IllegalStateException("PKCS#11 returned a slot count larger than the supplied buffer.");
        }

        System.out.println("\nSlot IDs:");
        for (int i = 0; i < count; i++) {

            CK_TOKEN_INFO info = new CK_TOKEN_INFO();

            rv = pkcs11.C_GetTokenInfo(slots[i], info);

            if (rv.longValue() != 0)
                continue;

            info.read();

            String label = new String(info.label).trim();
            String manufacturer =
                    new String(info.manufacturerID).trim();
            String model =
                    new String(info.model).trim();
            String serial =
                    new String(info.serialNumber).trim();

            TokenInfo token = new TokenInfo(
                    unsignedNativeLong(slots[i]),
                    label,
                    manufacturer,
                    model,
                    serial
            );

            tokens.add(token);
        }
        return tokens;
    }

    private static long unsignedNativeLong(NativeLong value) {
        return NativeLong.SIZE == 4
                ? Integer.toUnsignedLong(value.intValue())
                : value.longValue();
    }
}
