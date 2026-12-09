package components.firewallruleset;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;

import org.junit.Test;

/**
 * JUnit test fixture for {@code Packet}.
 */
public class PacketTest {

    /**
     * Accessors return the constructor arguments.
     */
    @Test
    public final void testAccessors() {
        Packet p = new Packet(Protocol.UDP, "8.8.8.8", 53);
        assertEquals(Protocol.UDP, p.protocol());
        assertEquals("8.8.8.8", p.sourceAddress());
        assertEquals(53, p.port());
    }

    /**
     * Equal fields give equal packets with equal hash codes.
     */
    @Test
    public final void testEqualsAndHashCode() {
        Packet a = new Packet(Protocol.TCP, "10.0.0.1", 22);
        Packet b = new Packet(Protocol.TCP, "10.0.0.1", 22);
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
    }

    /**
     * Any differing field makes packets unequal.
     */
    @Test
    public final void testNotEquals() {
        Packet a = new Packet(Protocol.TCP, "10.0.0.1", 22);
        assertNotEquals(a, new Packet(Protocol.UDP, "10.0.0.1", 22));
        assertNotEquals(a, new Packet(Protocol.TCP, "10.0.0.2", 22));
        assertNotEquals(a, new Packet(Protocol.TCP, "10.0.0.1", 23));
        assertFalse(a.equals(null));
    }

    /**
     * A packet equals itself.
     */
    @Test
    public final void testEqualsSelf() {
        Packet p = new Packet(Protocol.TCP, "10.0.0.1", 22);
        assertEquals(p, p);
    }

    /**
     * toString format.
     */
    @Test
    public final void testToString() {
        assertEquals("TCP 10.0.0.1 -> port 22",
                new Packet(Protocol.TCP, "10.0.0.1", 22).toString());
    }
}
