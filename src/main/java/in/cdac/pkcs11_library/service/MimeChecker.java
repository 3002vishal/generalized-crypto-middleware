package in.cdac.pkcs11_library.service;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks the mail (MIME entity) sent by the plugin before it is signed.
 * The same rules as the checks in the Node.js bridge (mimeProblem).
 * Returns null when the mail is acceptable, otherwise a message for the user.
 */
public final class MimeChecker {

    private static final int MAX_CHARS = 29 * 1024 * 1024;

    private static final Pattern LONE_CR = Pattern.compile("\\r(?!\\n)");
    private static final Pattern ALLOWED_HEADER = Pattern.compile(
            "^(Content-Type|Content-Transfer-Encoding|Content-Disposition|Content-ID|Content-Description|MIME-Version):",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern CONTENT_TYPE = Pattern.compile(
            "^Content-Type:\\s*([A-Za-z0-9!#$&^_.+-]+)/([A-Za-z0-9!#$&^_.+-]+)(.*)$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern CT_PARAMS = Pattern.compile(
            "^(\\s*;\\s*[A-Za-z0-9!#$&^_.+-]+=(\"[^\"\\r\\n]*\"|[^\\s;\"]+))*\\s*;?\\s*$");
    private static final Pattern CTE_HEADER = Pattern.compile(
            "^Content-Transfer-Encoding:", Pattern.CASE_INSENSITIVE);
    private static final Pattern CTE_VALUE = Pattern.compile(
            "^Content-Transfer-Encoding:\\s*(7bit|8bit|binary|base64|quoted-printable)\\s*$",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern BOUNDARY = Pattern.compile(
            ";\\s*boundary=(?:\"([^\"\\r\\n]{1,70})\"|([A-Za-z0-9'()+_,./:=?-]{1,70}))",
            Pattern.CASE_INSENSITIVE);

    private MimeChecker() {
    }

    public static String problem(String mime) {

        if (mime.length() > MAX_CHARS) {
            return "The message is too large.";
        }
        if (mime.indexOf('\u0000') >= 0 || LONE_CR.matcher(mime).find()) {
            return "The message contains invalid control characters.";
        }
        for (int i = 0; i < mime.length(); i++) {
            if (mime.charAt(i) > 0x7f) {
                return "The message contains non-ASCII characters. "
                        + "Attachment names and text must be encoded.";
            }
        }

        int sep = mime.indexOf("\r\n\r\n");
        if (sep < 1) {
            return "The message has no header/body separator.";
        }

        // Unfold continued header lines, then split into header lines.
        String[] headers = mime.substring(0, sep)
                .replaceAll("\\r\\n[ \\t]+", " ")
                .split("\\r\\n");

        if (!headers[0].regionMatches(true, 0, "Content-Type:", 0, 13)) {
            return "The message must start with a Content-Type header.";
        }
        for (String header : headers) {
            if (!ALLOWED_HEADER.matcher(header).find()) {
                return "The message has an unexpected MIME header.";
            }
        }

        Matcher ct = CONTENT_TYPE.matcher(headers[0]);
        if (!ct.matches()) {
            return "The Content-Type header is malformed.";
        }
        if (!CT_PARAMS.matcher(ct.group(3)).matches()) {
            return "The Content-Type header has unexpected content.";
        }

        for (String header : headers) {
            if (CTE_HEADER.matcher(header).find()
                    && !CTE_VALUE.matcher(header).matches()) {
                return "Unsupported Content-Transfer-Encoding.";
            }
        }

        if (ct.group(1).equalsIgnoreCase("multipart")) {

            Matcher b = BOUNDARY.matcher(ct.group(3));
            String boundary = null;
            if (b.find()) {
                boundary = b.group(1) != null ? b.group(1) : b.group(2);
            }
            if (boundary == null
                    || Character.isWhitespace(boundary.charAt(boundary.length() - 1))) {
                return "The multipart boundary is missing or malformed.";
            }

            String body = mime.substring(sep + 4);
            if (!body.startsWith("--" + boundary + "\r\n")
                    && !body.contains("\r\n--" + boundary + "\r\n")) {
                return "The multipart body does not start with its boundary.";
            }

            int end = body.length();
            while (end >= 2 && body.charAt(end - 2) == '\r' && body.charAt(end - 1) == '\n') {
                end -= 2;
            }
            String closing = "--" + boundary + "--";
            String trimmed = body.substring(0, end);
            if (!trimmed.equals(closing) && !trimmed.endsWith("\r\n" + closing)) {
                return "The multipart body is not closed.";
            }
        }

        return null;
    }
}