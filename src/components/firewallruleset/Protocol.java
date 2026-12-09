package components.firewallruleset;

/**
 * Transport-layer protocols understood by the firewall. {@code ANY} is only
 * meaningful inside a {@link Rule}, where it matches every protocol.
 */
public enum Protocol {

    /**
     * Transmission Control Protocol.
     */
    TCP,

    /**
     * User Datagram Protocol.
     */
    UDP,

    /**
     * Wildcard that matches both TCP and UDP.
     */
    ANY;

    /**
     * Reports whether a rule written for {@code this} protocol applies to
     * traffic using {@code other}.
     *
     * @param other
     *            the protocol to check
     * @return true iff {@code this} is ANY or {@code this} equals {@code other}
     * @requires other /= null
     * @ensures covers = (this = ANY or this = other)
     */
    public boolean covers(Protocol other) {
        assert other != null : "Violation of: other is not null";
        return this == ANY || this == other;
    }
}
