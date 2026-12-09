package components.firewallruleset;

/**
 * Layered implementations of secondary methods for {@code FirewallRuleSet},
 * along with the common methods {@code equals}, {@code hashCode}, and
 * {@code toString}. Every method here uses only kernel and Standard methods.
 */
public abstract class FirewallRuleSetSecondary implements FirewallRuleSet {

    /**
     * Multiplier used when combining rule hash codes.
     */
    private static final int HASH_MULTIPLIER = 31;

    /*
     * Common methods (from Object) -------------------------------------------
     */

    @Override
    public final boolean equals(Object obj) {
        if (obj == this) {
            return true;
        }
        if (!(obj instanceof FirewallRuleSet)) {
            return false;
        }
        FirewallRuleSet other = (FirewallRuleSet) obj;
        boolean same = this.size() == other.size();
        int pos = 0;
        while (same && pos < this.size()) {
            same = this.ruleAt(pos).equals(other.ruleAt(pos));
            pos++;
        }
        return same;
    }

    @Override
    public final int hashCode() {
        int result = 0;
        for (int pos = 0; pos < this.size(); pos++) {
            result = HASH_MULTIPLIER * result + this.ruleAt(pos).hashCode();
        }
        return result;
    }

    @Override
    public final String toString() {
        StringBuilder text = new StringBuilder("<");
        for (int pos = 0; pos < this.size(); pos++) {
            if (pos > 0) {
                text.append(", ");
            }
            text.append(this.ruleAt(pos));
        }
        text.append('>');
        return text.toString();
    }

    /*
     * Other non-kernel methods -----------------------------------------------
     */

    @Override
    public final void append(Rule rule) {
        assert rule != null : "Violation of: rule is not null";
        this.addRule(this.size(), rule);
    }

    @Override
    public final Rule ruleAt(int pos) {
        assert 0 <= pos && pos < this.size() : "Violation of: 0 <= pos < |this|";
        Rule rule = this.removeRule(pos);
        this.addRule(pos, rule);
        return rule;
    }

    @Override
    public final void moveRule(int from, int to) {
        assert 0 <= from
                && from < this.size() : "Violation of: 0 <= from < |this|";
        assert 0 <= to && to < this.size() : "Violation of: 0 <= to < |this|";
        Rule rule = this.removeRule(from);
        this.addRule(to, rule);
    }

    @Override
    public final int firstMatchIndex(Packet packet) {
        assert packet != null : "Violation of: packet is not null";
        int match = NO_MATCH;
        int pos = 0;
        while (match == NO_MATCH && pos < this.size()) {
            if (this.ruleAt(pos).matches(packet)) {
                match = pos;
            }
            pos++;
        }
        return match;
    }

    @Override
    public final Action evaluate(Packet packet) {
        assert packet != null : "Violation of: packet is not null";
        Action verdict = DEFAULT_ACTION;
        int match = this.firstMatchIndex(packet);
        if (match != NO_MATCH) {
            verdict = this.ruleAt(match).action();
        }
        return verdict;
    }

    @Override
    public final boolean isShadowed(int pos) {
        assert 0 <= pos && pos < this.size() : "Violation of: 0 <= pos < |this|";
        Rule target = this.ruleAt(pos);
        boolean shadowed = false;
        int earlier = 0;
        while (!shadowed && earlier < pos) {
            shadowed = this.ruleAt(earlier).covers(target);
            earlier++;
        }
        return shadowed;
    }

    @Override
    public final int shadowedCount() {
        int count = 0;
        for (int pos = 0; pos < this.size(); pos++) {
            if (this.isShadowed(pos)) {
                count++;
            }
        }
        return count;
    }
}
