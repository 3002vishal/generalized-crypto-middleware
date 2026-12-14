package in.cdac.pkcs11_library.pkcs11;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.NativeLong;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.NativeLongByReference;

/**
 * The few PKCS#11 functions needed to read the public certificates of a token without a PIN:
 * open a read-only session, search for certificate objects, read their value.
 * No login function is declared on purpose, so this class can never send a PIN to the token.
 */
public interface PublicCertLibrary extends Library {

    static PublicCertLibrary load(String dllPath) {
        return Native.load(dllPath, PublicCertLibrary.class);
    }

    NativeLong C_Initialize(Pointer pInitArgs);

    NativeLong C_Finalize(Pointer pReserved);

    NativeLong C_GetSlotList(byte tokenPresent, NativeLong[] pSlotList, NativeLongByReference pulCount);

    NativeLong C_OpenSession(NativeLong slotID, NativeLong flags, Pointer pApplication,
                             Pointer notify, NativeLongByReference phSession);

    NativeLong C_CloseSession(NativeLong hSession);

    NativeLong C_FindObjectsInit(NativeLong hSession, CK_ATTRIBUTE[] pTemplate, NativeLong ulCount);

    NativeLong C_FindObjects(NativeLong hSession, NativeLong[] phObject, NativeLong ulMaxObjectCount,
                             NativeLongByReference pulObjectCount);

    NativeLong C_FindObjectsFinal(NativeLong hSession);

    NativeLong C_GetAttributeValue(NativeLong hSession, NativeLong hObject,
                                   CK_ATTRIBUTE[] pTemplate, NativeLong ulCount);
}