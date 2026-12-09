package components.firewallruleset;

/**
 * An immutable packet-filtering rule. A rule matches a packet when the
 * packet's protocol, source address, and destination port all fall inside
 * the rule's protocol, source network, and port range.
 *
 * <p>
 * Because rules are immutable, they can be shared freely between rule sets
 * without aliasing concerns.
 * </p>
 *
 * @mathmodel type Rule is modeled by (action: Action, protocol: Protocol,
 *            network: integer, prefix: integer, low: integer, high: integer)
 * @constraint 0 <= this.prefix <= 32 and [this.network has zeros in every bit
 *             after the first this.prefix bits] and 0 <= this.low <=
 *             this.high <= MAX_PORT
 */
public final class Rule {

    /**
     * Smallest valid port number.
     */
    public static final int MIN_PORT = 0;

    /**
     * Largest valid port number.
     */
    public static final int MAX_PORT = 65535;

    /**
     * Verdict for matching packets.
     */
    private final Action action;

    /**
     * Protocol this rule applies to.
     */
    private final Protocol protocol;

    /**
     * Source network address, with host bits cleared.
     */
    private final int network;

    /**
     * Number of leading bits of the source address that must match.
     */
    private final int prefix;

    /**
     * Lowest destination port matched (inclusive).
     */
    private final int low;

    /**
     * Highest destination port matched (inclusive).
     */
    private final int high;

    /**
     * Creates a rule covering a range of destination ports.
     *
     * @param action
     *            the verdict for matching packets
     * @param protocol
     *            the protocol to match
     * @param sourceCidr
     *            the source network in CIDR notation, e.g. "10.0.0.0/8";
     *            host bits are ignored, so "10.1.2.3/8" means "10.0.0.0/8"
     * @param lowPort
     *            the lowest destination port matched
     * @param highPort
     *            the highest destination port matched
     * @requires action /= null and protocol /= null and
     *           Ipv4.isValidCidr(sourceCidr) and MIN_PORT <= lowPort <=
     *           highPort <= MAX_PORT
     * @ensures this = (action, protocol, [network of sourceCidr], [prefix of
     *          sourceCidr], lowPort, highPort)
     */
    public Rule(Action action, Protocol protocol, String sourceCidr,
            int lowPort, int highPort) {
        assert action != null : "Violation of: action is not null";
        assert protocol != null : "Violation of: protocol is not null";
        assert sourceCidr != null : "Violation of: sourceCidr is not null";
        assert Ipv4.isValidCidr(sourceCidr) : "Violation of: "
                + "sourceCidr is valid CIDR notation";
        assert MIN_PORT <= lowPort && lowPort <= highPort
                && highPort <= MAX_PORT : "Violation of: "
                        + "MIN_PORT <= lowPort <= highPort <= MAX_PORT";
        String[] parts = sourceCidr.split("/");
        this.action = action;
        this.protocol = protocol;
        this.prefix = Integer.parseInt(parts[1]);
        this.network = Ipv4.parse(parts[0]) & Ipv4.mask(this.prefix);
        this.low = lowPort;
        this.high = highPort;
    }

    /**
     * Creates a rule covering a single destination port.
     *
     * @param action
     *            the verdict for matching packets
     * @param protocol
     *            the protocol to match
     * @param sourceCidr
     *            the source network in CIDR notation
     * @param port
     *            the destination port matched
     * @requires action /= null and protocol /= null and
     *           Ipv4.isValidCidr(sourceCidr) and MIN_PORT <= port <= MAX_PORT
     * @ensures this = (action, protocol, [network of sourceCidr], [prefix of
     *          sourceCidr], port, port)
     */
    public Rule(Action action, Protocol protocol, String sourceCidr,
            int port) {
        this(action, protocol, sourceCidr, port, port);
    }

    /**
     * Returns the rule's verdict.
     *
     * @return the action
     * @ensures action = this.action
     */
    public Action action() {
        return this.action;
    }

    /**
     * Returns the protocol the rule applies to.
     *
     * @return the protocol
     * @ensures protocol = this.protocol
     */
    public Protocol protocol() {
        return this.protocol;
    }

    /**
     * Returns the source network in CIDR notation.
     *
     * @return the source network, e.g. "192.168.1.0/24"
     * @ensures sourceCidr = [this.network in dotted form] * "/" *
     *          [this.prefix]
     */
    public String sourceCidr() {
        return Ipv4.format(this.network) + "/" + this.prefix;
    }

    /**
     * Returns the lowest destination port matched.
     *
     * @return the low port
     * @ensures lowPort = this.low
     */
    public int lowPort() {
        return this.low;
    }

    /**
     * Returns the highest destination port matched.
     *
     * @return the high port
     * @ensures highPort = this.high
     */
    public int highPort() {
        return this.high;
    }

    /**
     * Reports whether this rule matches {@code packet}.
     *
     * @param packet
     *            the packet to check
     * @return true iff the packet's protocol, source, and port all fall
     *         inside this rule
     * @requires packet /= null
     * @ensures matches = [this.protocol covers packet.protocol] and [the
     *          first this.prefix bits of packet.source equal those of
     *          this.network] and this.low <= packet.port <= this.high
     */
    public boolean matches(Packet packet) {
        assert packet != null : "Violation of: packet is not null";
        return this.protocol.covers(packet.protocol())
                && (packet.sourceBits() & Ipv4.mask(this.prefix)) == this.network
                && this.low <= packet.port() && packet.port() <= this.high;
    }

    /**
     * Reports whether every packet matched by {@code other} is also matched
     * by {@code this}. If {@code this} comes before {@code other} in a rule
     * set, {@code other} can never fire.
     *
     * @param other
     *            the rule to compare against
     * @return true iff the packets matched by {@code other} are a subset of
     *         the packets matched by {@code this}
     * @requires other /= null
     * @ensures covers = [every packet matched by other is matched by this]
     */
    public boolean covers(Rule other) {
        assert other != null : "Violation of: other is not null";
        return this.protocol.covers(other.protocol)
                && this.prefix <= other.prefix
                && (other.network & Ipv4.mask(this.prefix)) == this.network
                && this.low <= other.low && other.high <= this.high;
    }

    @Override
    public boolean equals(Object obj) {
        if (obj == this) {
            return true;
        }
        if (!(obj instanceof Rule)) {
            return false;
        }
        Rule other = (Rule) obj;
        return this.action == other.action && this.protocol == other.protocol
                && this.network == other.network && this.prefix == other.prefix
                && this.low == other.low && this.high == other.high;
    }

    @Override
    public int hashCode() {
        final int multiplier = 31;
        int result = this.action.hashCode();
        result = multiplier * result + this.protocol.hashCode();
        result = multiplier * result + this.network;
        result = multiplier * result + this.prefix;
        result = multiplier * result + this.low;
        result = multiplier * result + this.high;
        return result;
    }

    @Override
    public String toString() {
        String ports = "port " + this.low;
        if (this.low != this.high) {
            ports = "ports " + this.low + "-" + this.high;
        }
        return this.action + " " + this.protocol + " from " + this.sourceCidr()
                + " to " + ports;
    }
}
