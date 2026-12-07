package in.cdac.pkcs11_library.pkcs11;


import com.sun.jna.Structure;
import com.sun.jna.NativeLong;
import java.util.List;

public class CK_TOKEN_INFO extends Structure {

    public byte[] label = new byte[32];
    public byte[] manufacturerID = new byte[32];
    public byte[] model = new byte[16];
    public byte[] serialNumber = new byte[16];

    // CK_ULONG is C's unsigned long: 32 bits on Windows, including Windows x64.
    public NativeLong flags = new NativeLong();

    public NativeLong ulMaxSessionCount = new NativeLong();
    public NativeLong ulSessionCount = new NativeLong();
    public NativeLong ulMaxRwSessionCount = new NativeLong();
    public NativeLong ulRwSessionCount = new NativeLong();

    public NativeLong ulMaxPinLen = new NativeLong();
    public NativeLong ulMinPinLen = new NativeLong();

    public NativeLong ulTotalPublicMemory = new NativeLong();
    public NativeLong ulFreePublicMemory = new NativeLong();

    public NativeLong ulTotalPrivateMemory = new NativeLong();
    public NativeLong ulFreePrivateMemory = new NativeLong();

    public CK_VERSION hardwareVersion = new CK_VERSION();
    public CK_VERSION firmwareVersion = new CK_VERSION();

    public byte[] utcTime = new byte[16];

    @Override
    protected List<String> getFieldOrder() {
        return List.of(
                "label",
                "manufacturerID",
                "model",
                "serialNumber",
                "flags",
                "ulMaxSessionCount",
                "ulSessionCount",
                "ulMaxRwSessionCount",
                "ulRwSessionCount",
                "ulMaxPinLen",
                "ulMinPinLen",
                "ulTotalPublicMemory",
                "ulFreePublicMemory",
                "ulTotalPrivateMemory",
                "ulFreePrivateMemory",
                "hardwareVersion",
                "firmwareVersion",
                "utcTime"
        );
    }
}
