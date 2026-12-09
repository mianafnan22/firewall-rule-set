package components.firewallruleset;

import components.sequence.Sequence;
import components.sequence.Sequence1L;

/**
 * {@code FirewallRuleSet} represented as a {@code Sequence} of rules, with
 * implementations of the primary methods.
 *
 * @convention [no entry of $this.rules is null]
 * @correspondence this = $this.rules
 */
public class FirewallRuleSet1L extends FirewallRuleSetSecondary {

    /*
     * Private members --------------------------------------------------------
     */

    /**
     * The rules, in evaluation order.
     */
    private Sequence<Rule> rules;

    /**
     * Creator of initial representation.
     */
    private void createNewRep() {
        this.rules = new Sequence1L<>();
    }

    /*
     * Constructors -----------------------------------------------------------
     */

    /**
     * No-argument constructor.
     */
    public FirewallRuleSet1L() {
        this.createNewRep();
    }

    /*
     * Standard methods -------------------------------------------------------
     */

    @Override
    public final FirewallRuleSet newInstance() {
        try {
            return this.getClass().getConstructor().newInstance();
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(
                    "Cannot construct object of type " + this.getClass());
        }
    }

    @Override
    public final void clear() {
        this.createNewRep();
    }

    @Override
    public final void transferFrom(FirewallRuleSet source) {
        assert source != null : "Violation of: source is not null";
        assert source != this : "Violation of: source is not this";
        assert source instanceof FirewallRuleSet1L : ""
                + "Violation of: source is of dynamic type FirewallRuleSet1L";
        /*
         * This cast cannot fail since the assert above would have stopped
         * execution in that case.
         */
        FirewallRuleSet1L localSource = (FirewallRuleSet1L) source;
        this.rules = localSource.rules;
        localSource.createNewRep();
    }

    /*
     * Kernel methods ---------------------------------------------------------
     */

    @Override
    public final void addRule(int pos, Rule rule) {
        assert rule != null : "Violation of: rule is not null";
        assert 0 <= pos
                && pos <= this.rules.length() : "Violation of: 0 <= pos <= |this|";
        this.rules.add(pos, rule);
    }

    @Override
    public final Rule removeRule(int pos) {
        assert 0 <= pos
                && pos < this.rules.length() : "Violation of: 0 <= pos < |this|";
        return this.rules.remove(pos);
    }

    @Override
    public final int size() {
        return this.rules.length();
    }
}
