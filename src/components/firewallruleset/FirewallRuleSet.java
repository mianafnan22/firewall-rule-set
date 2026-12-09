package components.firewallruleset;

/**
 * {@code FirewallRuleSetKernel} enhanced with secondary methods for editing,
 * evaluating, and auditing a rule set.
 *
 * <p>
 * Evaluation uses first-match semantics: a packet receives the action of the
 * earliest rule that matches it. Packets that match no rule receive
 * {@link #DEFAULT_ACTION}, which is DENY (a default-deny policy).
 * </p>
 */
public interface FirewallRuleSet extends FirewallRuleSetKernel {

    /**
     * Action applied to packets that match no rule.
     */
    Action DEFAULT_ACTION = Action.DENY;

    /**
     * Value returned by {@link #firstMatchIndex(Packet)} when no rule matches.
     */
    int NO_MATCH = -1;

    /**
     * Adds {@code rule} to the end of {@code this}.
     *
     * @param rule
     *            the rule to add
     * @updates this
     * @requires rule /= null
     * @ensures this = #this * <rule>
     */
    void append(Rule rule);

    /**
     * Reports the rule at position {@code pos} of {@code this}.
     *
     * @param pos
     *            the position of the rule
     * @return the rule at {@code pos}
     * @requires 0 <= pos < |this|
     * @ensures <ruleAt> = this[pos, pos+1)
     */
    Rule ruleAt(int pos);

    /**
     * Moves the rule at position {@code from} so that it ends up at position
     * {@code to}, shifting the rules in between.
     *
     * @param from
     *            the current position of the rule
     * @param to
     *            the position the rule should end up at
     * @updates this
     * @requires 0 <= from < |this| and 0 <= to < |this|
     * @ensures [this is #this with the rule #this[from, from+1) removed and
     *          then reinserted so that this[to, to+1) = #this[from, from+1)]
     */
    void moveRule(int from, int to);

    /**
     * Reports the position of the first rule in {@code this} that matches
     * {@code packet}, or {@link #NO_MATCH} if none does.
     *
     * @param packet
     *            the packet to check
     * @return the position of the first matching rule, or NO_MATCH
     * @requires packet /= null
     * @ensures if [some rule in this matches packet] then
     *          [this[firstMatchIndex] matches packet and no rule in
     *          this[0, firstMatchIndex) matches packet] else
     *          firstMatchIndex = NO_MATCH
     */
    int firstMatchIndex(Packet packet);

    /**
     * Reports the firewall's verdict for {@code packet}.
     *
     * @param packet
     *            the packet to evaluate
     * @return the action of the first matching rule, or DEFAULT_ACTION
     * @requires packet /= null
     * @ensures if firstMatchIndex(packet) = NO_MATCH then
     *          evaluate = DEFAULT_ACTION else
     *          evaluate = this[firstMatchIndex(packet)].action
     */
    Action evaluate(Packet packet);

    /**
     * Reports whether the rule at position {@code pos} is shadowed, meaning an
     * earlier rule matches every packet it matches, so it can never fire. This
     * check compares against one earlier rule at a time; it does not detect a
     * rule hidden by the combination of several earlier rules.
     *
     * @param pos
     *            the position of the rule to check
     * @return true iff some earlier rule covers the rule at {@code pos}
     * @requires 0 <= pos < |this|
     * @ensures isShadowed = [there exists i such that 0 <= i < pos and
     *          this[i] covers this[pos]]
     */
    boolean isShadowed(int pos);

    /**
     * Reports how many rules in {@code this} are shadowed.
     *
     * @return the number of shadowed rules
     * @ensures shadowedCount = |{pos : 0 <= pos < |this| and isShadowed(pos)}|
     */
    int shadowedCount();
}
