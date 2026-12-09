package components.firewallruleset;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * JUnit test fixture for {@code Rule}.
 */
public class RuleTest {

    /**
     * Rule: allow SSH from 192.168.1.0/24.
     */
    private static final Rule SSH_LAN = new Rule(Action.ALLOW, Protocol.TCP,
            "192.168.1.0/24", 22);

    /**
     * Rule: allow TCP ports 1024-2048 from 10.0.0.0/8.
     */
    private static final Rule HIGH_PORTS = new Rule(Action.ALLOW, Protocol.TCP,
            "10.0.0.0/8", 1024, 2048);

    /*
     * Constructors and accessors ---------------------------------------------
     */

    /**
     * Single-port constructor sets both ends of the range.
     */
    @Test
    public final void testSinglePortConstructor() {
        assertEquals(Action.ALLOW, SSH_LAN.action());
        assertEquals(Protocol.TCP, SSH_LAN.protocol());
        assertEquals("192.168.1.0/24", SSH_LAN.sourceCidr());
        assertEquals(22, SSH_LAN.lowPort());
        assertEquals(22, SSH_LAN.highPort());
    }

    /**
     * Range constructor.
     */
    @Test
    public final void testRangeConstructor() {
        assertEquals(1024, HIGH_PORTS.lowPort());
        assertEquals(2048, HIGH_PORTS.highPort());
        assertEquals("10.0.0.0/8", HIGH_PORTS.sourceCidr());
    }

    /**
     * Host bits in the CIDR are cleared.
     */
    @Test
    public final void testHostBitsNormalized() {
        Rule r = new Rule(Action.ALLOW, Protocol.TCP, "192.168.1.77/24", 22);
        assertEquals("192.168.1.0/24", r.sourceCidr());
        assertEquals(SSH_LAN, r);
    }

    /**
     * Boundary ports 0 and 65535 are accepted.
     */
    @Test
    public final void testPortBoundaries() {
        Rule r = new Rule(Action.DENY, Protocol.ANY, "0.0.0.0/0",
                Rule.MIN_PORT, Rule.MAX_PORT);
        assertEquals(0, r.lowPort());
        assertEquals(65535, r.highPort());
    }

    /*
     * matches ----------------------------------------------------------------
     */

    /**
     * Matching protocol, network, and port.
     */
    @Test
    public final void testMatchesExact() {
        assertTrue(SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.1.9", 22)));
    }

    /**
     * Source outside the network.
     */
    @Test
    public final void testMatchesWrongNetwork() {
        assertFalse(
                SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.2.9", 22)));
    }

    /**
     * Wrong protocol.
     */
    @Test
    public final void testMatchesWrongProtocol() {
        assertFalse(SSH_LAN.matches(new Packet(Protocol.UDP, "192.168.1.9", 22)));
    }

    /**
     * Wrong port.
     */
    @Test
    public final void testMatchesWrongPort() {
        assertFalse(SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.1.9", 23)));
    }

    /**
     * ANY protocol matches both TCP and UDP.
     */
    @Test
    public final void testMatchesAnyProtocol() {
        Rule r = new Rule(Action.DENY, Protocol.ANY, "192.168.1.0/24", 53);
        assertTrue(r.matches(new Packet(Protocol.TCP, "192.168.1.9", 53)));
        assertTrue(r.matches(new Packet(Protocol.UDP, "192.168.1.9", 53)));
    }

    /**
     * A /0 network matches every address.
     */
    @Test
    public final void testMatchesSlashZero() {
        Rule r = new Rule(Action.ALLOW, Protocol.TCP, "0.0.0.0/0", 443);
        assertTrue(r.matches(new Packet(Protocol.TCP, "0.0.0.0", 443)));
        assertTrue(r.matches(new Packet(Protocol.TCP, "255.255.255.255", 443)));
    }

    /**
     * A /32 network matches only one host.
     */
    @Test
    public final void testMatchesSlashThirtyTwo() {
        Rule r = new Rule(Action.ALLOW, Protocol.TCP, "10.1.2.3/32", 22);
        assertTrue(r.matches(new Packet(Protocol.TCP, "10.1.2.3", 22)));
        assertFalse(r.matches(new Packet(Protocol.TCP, "10.1.2.4", 22)));
    }

    /**
     * First and last addresses of a /24 match; neighbors do not.
     */
    @Test
    public final void testMatchesNetworkEdges() {
        assertTrue(SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.1.0", 22)));
        assertTrue(
                SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.1.255", 22)));
        assertFalse(
                SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.0.255", 22)));
        assertFalse(SSH_LAN.matches(new Packet(Protocol.TCP, "192.168.2.0", 22)));
    }

    /**
     * Port range boundaries are inclusive.
     */
    @Test
    public final void testMatchesPortRangeEdges() {
        assertFalse(HIGH_PORTS.matches(new Packet(Protocol.TCP, "10.0.0.1", 1023)));
        assertTrue(HIGH_PORTS.matches(new Packet(Protocol.TCP, "10.0.0.1", 1024)));
        assertTrue(HIGH_PORTS.matches(new Packet(Protocol.TCP, "10.0.0.1", 2048)));
        assertFalse(HIGH_PORTS.matches(new Packet(Protocol.TCP, "10.0.0.1", 2049)));
    }

    /**
     * Addresses with the high bit set (above 127.x.x.x) match correctly.
     */
    @Test
    public final void testMatchesHighBitAddress() {
        Rule r = new Rule(Action.ALLOW, Protocol.TCP, "200.0.0.0/8", 80);
        assertTrue(r.matches(new Packet(Protocol.TCP, "200.9.9.9", 80)));
        assertFalse(r.matches(new Packet(Protocol.TCP, "201.9.9.9", 80)));
    }

    /*
     * covers -----------------------------------------------------------------
     */

    /**
     * A rule covers itself.
     */
    @Test
    public final void testCoversSelf() {
        assertTrue(SSH_LAN.covers(SSH_LAN));
    }

    /**
     * A broader network covers a narrower one.
     */
    @Test
    public final void testCoversNarrowerNetwork() {
        Rule host = new Rule(Action.DENY, Protocol.TCP, "192.168.1.5/32", 22);
        assertTrue(SSH_LAN.covers(host));
        assertFalse(host.covers(SSH_LAN));
    }

    /**
     * ANY covers TCP, but TCP does not cover ANY.
     */
    @Test
    public final void testCoversProtocol() {
        Rule any = new Rule(Action.DENY, Protocol.ANY, "192.168.1.0/24", 22);
        assertTrue(any.covers(SSH_LAN));
        assertFalse(SSH_LAN.covers(any));
    }

    /**
     * A wider port range covers a narrower one; partial overlap does not.
     */
    @Test
    public final void testCoversPortRange() {
        Rule inside = new Rule(Action.ALLOW, Protocol.TCP, "10.0.0.0/8", 1500);
        Rule overlap = new Rule(Action.ALLOW, Protocol.TCP, "10.0.0.0/8", 2000,
                3000);
        assertTrue(HIGH_PORTS.covers(inside));
        assertFalse(HIGH_PORTS.covers(overlap));
    }

    /**
     * Disjoint networks do not cover each other.
     */
    @Test
    public final void testCoversDisjointNetworks() {
        Rule other = new Rule(Action.ALLOW, Protocol.TCP, "192.168.2.0/24", 22);
        assertFalse(SSH_LAN.covers(other));
        assertFalse(other.covers(SSH_LAN));
    }

    /**
     * Action does not affect coverage.
     */
    @Test
    public final void testCoversIgnoresAction() {
        Rule deny = new Rule(Action.DENY, Protocol.TCP, "192.168.1.0/24", 22);
        assertTrue(deny.covers(SSH_LAN));
    }

    /*
     * Common methods ---------------------------------------------------------
     */

    /**
     * Rules differing only in action are not equal.
     */
    @Test
    public final void testEqualsDifferentAction() {
        Rule deny = new Rule(Action.DENY, Protocol.TCP, "192.168.1.0/24", 22);
        assertNotEquals(SSH_LAN, deny);
    }

    /**
     * A rule is not equal to null or another type.
     */
    @Test
    public final void testEqualsNullAndOtherType() {
        assertFalse(SSH_LAN.equals(null));
        assertFalse(SSH_LAN.equals("ALLOW TCP from 192.168.1.0/24 to port 22"));
    }

    /**
     * Equal rules have equal hash codes.
     */
    @Test
    public final void testHashCode() {
        Rule copy = new Rule(Action.ALLOW, Protocol.TCP, "192.168.1.0/24", 22);
        assertEquals(SSH_LAN.hashCode(), copy.hashCode());
    }

    /**
     * toString for a single port.
     */
    @Test
    public final void testToStringSinglePort() {
        assertEquals("ALLOW TCP from 192.168.1.0/24 to port 22",
                SSH_LAN.toString());
    }

    /**
     * toString for a port range.
     */
    @Test
    public final void testToStringRange() {
        assertEquals("ALLOW TCP from 10.0.0.0/8 to ports 1024-2048",
                HIGH_PORTS.toString());
    }
}
