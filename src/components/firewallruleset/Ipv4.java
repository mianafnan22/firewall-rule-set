package components.firewallruleset;

/**
 * Utility methods for converting IPv4 addresses between dotted-decimal text
 * (e.g., "192.168.1.10") and their 32-bit integer form.
 */
public final class Ipv4 {

    /**
     * Number of octets in an IPv4 address.
     */
    private static final int OCTET_COUNT = 4;

    /**
     * Number of bits in one octet.
     */
    private static final int BITS_PER_OCTET = 8;

    /**
     * Largest value an octet can hold.
     */
    private static final int MAX_OCTET = 255;

    /**
     * Longest decimal representation of an octet.
     */
    private static final int MAX_OCTET_DIGITS = 3;

    /**
     * Number of bits in an IPv4 address; also the longest prefix length.
     */
    public static final int ADDRESS_BITS = 32;

    /**
     * Private constructor so this utility class cannot be instantiated.
     */
    private Ipv4() {
    }

    /**
     * Reports whether {@code text} is a well-formed dotted-decimal IPv4
     * address.
     *
     * @param text
     *            the text to check
     * @return true iff {@code text} is four decimal octets in [0, 255]
     *         separated by periods
     * @requires text /= null
     * @ensures isValidAddress = [text is a dotted-decimal IPv4 address]
     */
    public static boolean isValidAddress(String text) {
        assert text != null : "Violation of: text is not null";
        String[] octets = text.split("\\.", -1);
        boolean valid = octets.length == OCTET_COUNT;
        int i = 0;
        while (valid && i < octets.length) {
            valid = isValidOctet(octets[i]);
            i++;
        }
        return valid;
    }

    /**
     * Reports whether {@code text} is a well-formed CIDR block such as
     * "10.0.0.0/8".
     *
     * @param text
     *            the text to check
     * @return true iff {@code text} is an IPv4 address, a slash, and a prefix
     *         length in [0, 32]
     * @requires text /= null
     * @ensures isValidCidr = [text is address/prefix with 0 <= prefix <= 32]
     */
    public static boolean isValidCidr(String text) {
        assert text != null : "Violation of: text is not null";
        String[] parts = text.split("/", -1);
        boolean valid = parts.length == 2 && isValidAddress(parts[0])
                && isDigits(parts[1]) && parts[1].length() <= 2;
        if (valid) {
            int prefix = Integer.parseInt(parts[1]);
            valid = prefix <= ADDRESS_BITS;
        }
        return valid;
    }

    /**
     * Converts a dotted-decimal address to its 32-bit integer form.
     *
     * @param text
     *            the address to convert
     * @return the address as a 32-bit integer
     * @requires isValidAddress(text)
     * @ensures parse = [the 32 bits encoded by text]
     */
    public static int parse(String text) {
        assert text != null : "Violation of: text is not null";
        assert isValidAddress(text) : "Violation of: text is a valid address";
        String[] octets = text.split("\\.");
        int address = 0;
        for (String octet : octets) {
            address = (address << BITS_PER_OCTET) | Integer.parseInt(octet);
        }
        return address;
    }

    /**
     * Converts a 32-bit address to dotted-decimal text.
     *
     * @param address
     *            the address to convert
     * @return the dotted-decimal form of {@code address}
     * @ensures parse(format) = address
     */
    public static String format(int address) {
        StringBuilder text = new StringBuilder();
        for (int i = OCTET_COUNT - 1; i >= 0; i--) {
            int octet = (address >>> (i * BITS_PER_OCTET)) & MAX_OCTET;
            text.append(octet);
            if (i > 0) {
                text.append('.');
            }
        }
        return text.toString();
    }

    /**
     * Returns the network mask for the given prefix length (e.g., 24 gives
     * 255.255.255.0).
     *
     * @param prefixLength
     *            number of leading one bits
     * @return the mask with {@code prefixLength} leading ones followed by
     *         zeros
     * @requires 0 <= prefixLength <= 32
     * @ensures mask = [prefixLength one bits followed by 32 - prefixLength
     *          zero bits]
     */
    public static int mask(int prefixLength) {
        assert 0 <= prefixLength
                && prefixLength <= ADDRESS_BITS : "Violation of: "
                        + "0 <= prefixLength <= 32";
        int result = 0;
        if (prefixLength > 0) {
            result = -1 << (ADDRESS_BITS - prefixLength);
        }
        return result;
    }

    /**
     * Reports whether {@code text} is a decimal octet in [0, 255].
     *
     * @param text
     *            the text to check
     * @return true iff {@code text} is one to three digits with value at most
     *         255
     */
    private static boolean isValidOctet(String text) {
        return isDigits(text) && text.length() <= MAX_OCTET_DIGITS
                && Integer.parseInt(text) <= MAX_OCTET;
    }

    /**
     * Reports whether {@code text} is a nonempty string of ASCII digits.
     *
     * @param text
     *            the text to check
     * @return true iff {@code text} is nonempty and every character is 0-9
     */
    private static boolean isDigits(String text) {
        boolean digits = !text.isEmpty();
        int i = 0;
        while (digits && i < text.length()) {
            char c = text.charAt(i);
            digits = '0' <= c && c <= '9';
            i++;
        }
        return digits;
    }
}
