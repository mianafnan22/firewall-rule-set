package components.firewallruleset;

import components.standard.Standard;

/**
 * Firewall rule set kernel component with primary methods. A rule set is an
 * ordered list of packet-filtering rules; order matters because the firewall
 * applies the first rule that matches a packet.
 *
 * @mathsubtypes <pre>
 * RULE is modeled by Rule (see {@link Rule})
 * </pre>
 * @mathmodel type FirewallRuleSetKernel is modeled by string of RULE
 * @initially <pre>
 * ():
 *  ensures
 *   this = <>
 * </pre>
 */
public interface FirewallRuleSetKernel extends Standard<FirewallRuleSet> {

    /**
     * Inserts {@code rule} at position {@code pos} of {@code this}.
     *
     * @param pos
     *            the position at which to insert
     * @param rule
     *            the rule to insert
     * @updates this
     * @requires rule /= null and 0 <= pos <= |this|
     * @ensures this = #this[0, pos) * <rule> * #this[pos, |#this|)
     */
    void addRule(int pos, Rule rule);

    /**
     * Removes and returns the rule at position {@code pos} of {@code this}.
     *
     * @param pos
     *            the position of the rule to remove
     * @return the removed rule
     * @updates this
     * @requires 0 <= pos < |this|
     * @ensures <removeRule> = #this[pos, pos+1) and
     *          this = #this[0, pos) * #this[pos+1, |#this|)
     */
    Rule removeRule(int pos);

    /**
     * Reports the number of rules in {@code this}.
     *
     * @return the number of rules
     * @ensures size = |this|
     */
    int size();
}
