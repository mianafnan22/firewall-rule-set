package components.firewallruleset;

/**
 * An immutable description of an incoming network packet: the fields a
 * packet-filtering firewall inspects.
 *
 * @mathmodel type Packet is modeled by (protocol: Protocol, source: integer,
 *            port: integer)
 * @constraint this.protocol /= ANY and 0 <= this.port <= Rule.MAX_PORT
 */
public final class Packet {

    /**
     * Transport protocol of the packet.
     */
    private final Protocol protocol;

    /**
     * Source IPv4 address as a 32-bit integer.
     */
    private final int source;

    /**
     * Destination port.
     */
    private final int port;

    /**
     * Creates a packet.
     *
     * @param protocol
     *            the transport protocol
     * @param sourceAddress
     *            the source address in dotted-decimal form
     * @param port
     *            the destination port
     * @requires protocol /= null and protocol /= ANY and
     *           Ipv4.isValidAddress(sourceAddress) and 0 <= port <=
     *           Rule.MAX_PORT
     * @ensures this = (protocol, [sourceAddress as integer], port)
     */
    public Packet(Protocol protocol, String sourceAddress, int port) {
        assert protocol != null : "Violation of: protocol is not null";
        assert protocol != Protocol.ANY : "Violation of: protocol is not ANY";
        assert sourceAddress != null : "Violation of: sourceAddress is not null";
        assert Rule.MIN_PORT <= port
                && port <= Rule.MAX_PORT : "Violation of: port is in range";
        this.protocol = protocol;
        this.source = Ipv4.parse(sourceAddress);
        this.port = port;
    }

    /**
     * Returns the packet's protocol.
     *
     * @return the protocol
     * @ensures protocol = this.protocol
     */
    public Protocol protocol() {
        return this.protocol;
    }

    /**
     * Returns the packet's source address in dotted-decimal form.
     *
     * @return the source address
     * @ensures Ipv4.parse(sourceAddress) = this.source
     */
    public String sourceAddress() {
        return Ipv4.format(this.source);
    }

    /**
     * Returns the packet's destination port.
     *
     * @return the destination port
     * @ensures port = this.port
     */
    public int port() {
        return this.port;
    }

    /**
     * Returns the source address as a 32-bit integer, for matching against
     * rules.
     *
     * @return the source address bits
     * @ensures sourceBits = this.source
     */
    int sourceBits() {
        return this.source;
    }

    @Override
    public boolean equals(Object obj) {
        if (obj == this) {
            return true;
        }
        if (!(obj instanceof Packet)) {
            return false;
        }
        Packet other = (Packet) obj;
        return this.protocol == other.protocol && this.source == other.source
                && this.port == other.port;
    }

    @Override
    public int hashCode() {
        final int multiplier = 31;
        int result = this.protocol.hashCode();
        result = multiplier * result + this.source;
        result = multiplier * result + this.port;
        return result;
    }

    @Override
    public String toString() {
        return this.protocol + " " + this.sourceAddress() + " -> port "
                + this.port;
    }
}
