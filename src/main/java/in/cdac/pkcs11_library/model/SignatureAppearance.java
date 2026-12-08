package in.cdac.pkcs11_library.model;

/** An optional uploaded image and whether the certificate identity/date should be shown. */
public record SignatureAppearance(byte[] imageBytes, boolean showDetails) {
    public static final int MAX_IMAGE_BYTES = 2 * 1024 * 1024;

    public SignatureAppearance {
        if (imageBytes != null && imageBytes.length > MAX_IMAGE_BYTES) {
            throw new IllegalArgumentException("Choose a signature image of 2 MiB or less.");
        }
        imageBytes = imageBytes == null ? null : imageBytes.clone();
    }

    @Override
    public byte[] imageBytes() { return imageBytes == null ? null : imageBytes.clone(); }

    public static SignatureAppearance defaultAppearance() {
        return new SignatureAppearance(null, true);
    }
}
