package components.firewallruleset;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * JUnit test fixture for {@code Ipv4} and {@code Protocol}.
 */
public class Ipv4Test {

    /**
     * Well-formed addresses, including the extremes.
     */
    @Test
    public final void testIsValidAddressGood() {
        assertTrue(Ipv4.isValidAddress("0.0.0.0"));
        assertTrue(Ipv4.isValidAddress("192.168.1.10"));
        assertTrue(Ipv4.isValidAddress("255.255.255.255"));
    }

    /**
     * Malformed addresses are rejected.
     */
    @Test
    public final void testIsValidAddressBad() {
        assertFalse(Ipv4.isValidAddress(""));
        assertFalse(Ipv4.isValidAddress("256.0.0.1"));
        assertFalse(Ipv4.isValidAddress("1.2.3"));
        assertFalse(Ipv4.isValidAddress("1.2.3.4.5"));
        assertFalse(Ipv4.isValidAddress("1.2..4"));
        assertFalse(Ipv4.isValidAddress("1.2.3.4."));
        assertFalse(Ipv4.isValidAddress("a.b.c.d"));
        assertFalse(Ipv4.isValidAddress("1.2.3.-4"));
        assertFalse(Ipv4.isValidAddress("1.2.3.0004"));
    }

    /**
     * Well-formed and malformed CIDR blocks.
     */
    @Test
    public final void testIsValidCidr() {
        assertTrue(Ipv4.isValidCidr("0.0.0.0/0"));
        assertTrue(Ipv4.isValidCidr("10.0.0.0/8"));
        assertTrue(Ipv4.isValidCidr("10.0.0.1/32"));
        assertFalse(Ipv4.isValidCidr("10.0.0.0/33"));
        assertFalse(Ipv4.isValidCidr("10.0.0.0"));
        assertFalse(Ipv4.isValidCidr("10.0.0.0/"));
        assertFalse(Ipv4.isValidCidr("10.0.0.0/8/8"));
        assertFalse(Ipv4.isValidCidr("10.0.0/8"));
        assertFalse(Ipv4.isValidCidr("10.0.0.0/x"));
    }

    /**
     * Parsing then formatting returns the original text.
     */
    @Test
    public final void testParseFormatRoundTrip() {
        String[] addresses = { "0.0.0.0", "10.0.0.1", "127.255.255.255",
            "128.0.0.0", "192.168.1.10", "255.255.255.255" };
        for (String address : addresses) {
            assertEquals(address, Ipv4.format(Ipv4.parse(address)));
        }
    }

    /**
     * Parsed values match hand-computed bit patterns.
     */
    @Test
    public final void testParseValues() {
        assertEquals(0, Ipv4.parse("0.0.0.0"));
        assertEquals(0x0A000001, Ipv4.parse("10.0.0.1"));
        assertEquals(-1, Ipv4.parse("255.255.255.255"));
    }

    /**
     * Masks at the boundaries and in the middle.
     */
    @Test
    public final void testMask() {
        assertEquals(0, Ipv4.mask(0));
        assertEquals(0xFF000000, Ipv4.mask(8));
        assertEquals(0xFFFFFF00, Ipv4.mask(24));
        assertEquals(0xFFFFFFFE, Ipv4.mask(31));
        assertEquals(-1, Ipv4.mask(32));
    }

    /**
     * Protocol coverage rules.
     */
    @Test
    public final void testProtocolCovers() {
        assertTrue(Protocol.ANY.covers(Protocol.TCP));
        assertTrue(Protocol.ANY.covers(Protocol.UDP));
        assertTrue(Protocol.ANY.covers(Protocol.ANY));
        assertTrue(Protocol.TCP.covers(Protocol.TCP));
        assertFalse(Protocol.TCP.covers(Protocol.UDP));
        assertFalse(Protocol.UDP.covers(Protocol.ANY));
    }
}
