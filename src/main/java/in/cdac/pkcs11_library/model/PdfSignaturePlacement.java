package in.cdac.pkcs11_library.model;

/** A zero-based page and a rectangle expressed as fractions of the displayed page. */
public record PdfSignaturePlacement(
        int pageNumber,
        double percentX,
        double percentY,
        double percentWidth,
        double percentHeight
) {
    public void validate() {
        if (pageNumber < 0 || !finiteFraction(percentX) || !finiteFraction(percentY)
                || !finiteFraction(percentWidth) || !finiteFraction(percentHeight)
                || percentWidth <= 0 || percentHeight <= 0
                || percentX + percentWidth > 1.000001 || percentY + percentHeight > 1.000001) {
            throw new IllegalArgumentException("Choose a signature box entirely inside a PDF page.");
        }
    }

    private static boolean finiteFraction(double value) {
        return Double.isFinite(value) && value >= 0 && value <= 1;
    }
}
