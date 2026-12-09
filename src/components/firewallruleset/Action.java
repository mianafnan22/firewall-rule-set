package components.firewallruleset;

/**
 * The verdict that a firewall {@link Rule} assigns to the packets it matches.
 */
public enum Action {

    /**
     * Let the packet through the firewall.
     */
    ALLOW,

    /**
     * Drop the packet at the firewall.
     */
    DENY
}
