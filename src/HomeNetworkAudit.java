import components.firewallruleset.Action;
import components.firewallruleset.FirewallRuleSet;
import components.firewallruleset.FirewallRuleSet1L;
import components.firewallruleset.Packet;
import components.firewallruleset.Protocol;
import components.firewallruleset.Rule;
import components.simplewriter.SimpleWriter;
import components.simplewriter.SimpleWriter1L;

/**
 * Use case 1: using {@code FirewallRuleSet} on its own to configure a home
 * network firewall, audit it for a misordered rule, fix the problem, and
 * confirm the fix by replaying the same traffic.
 */
public final class HomeNetworkAudit {

    /**
     * Port for SSH.
     */
    private static final int SSH = 22;

    /**
     * Port for DNS.
     */
    private static final int DNS = 53;

    /**
     * Port for HTTPS.
     */
    private static final int HTTPS = 443;

    /**
     * Port for a network printer (JetDirect).
     */
    private static final int PRINTER = 9100;

    /**
     * Port for Telnet.
     */
    private static final int TELNET = 23;

    /**
     * Private constructor so this utility class cannot be instantiated.
     */
    private HomeNetworkAudit() {
    }

    /**
     * Prints every rule in {@code rules}, flagging shadowed ones.
     *
     * @param out
     *            the output stream
     * @param rules
     *            the rule set to print
     * @updates out.content
     * @requires out.is_open
     * @ensures out.content = #out.content * [a numbered listing of rules]
     */
    private static void printRules(SimpleWriter out, FirewallRuleSet rules) {
        for (int pos = 0; pos < rules.size(); pos++) {
            String flag = "";
            if (rules.isShadowed(pos)) {
                flag = "   <-- SHADOWED: can never fire";
            }
            out.println("  " + pos + ": " + rules.ruleAt(pos) + flag);
        }
    }

    /**
     * Evaluates each packet against {@code rules} and prints the verdict and
     * the rule responsible.
     *
     * @param out
     *            the output stream
     * @param rules
     *            the rule set to apply
     * @param traffic
     *            the packets to evaluate
     * @updates out.content
     * @requires out.is_open
     * @ensures out.content = #out.content * [one verdict line per packet]
     */
    private static void replay(SimpleWriter out, FirewallRuleSet rules,
            Packet[] traffic) {
        for (Packet packet : traffic) {
            Action verdict = rules.evaluate(packet);
            int match = rules.firstMatchIndex(packet);
            String reason = "default policy";
            if (match != FirewallRuleSet.NO_MATCH) {
                reason = "rule " + match;
            }
            out.println("  " + verdict + "  " + packet + "  (" + reason + ")");
        }
    }

    /**
     * Main method.
     *
     * @param args
     *            the command line arguments
     */
    public static void main(String[] args) {
        SimpleWriter out = new SimpleWriter1L();

        FirewallRuleSet rules = new FirewallRuleSet1L();
        rules.append(new Rule(Action.ALLOW, Protocol.TCP, "0.0.0.0/0", HTTPS));
        rules.append(new Rule(Action.ALLOW, Protocol.UDP, "192.168.1.0/24", DNS));
        rules.append(
                new Rule(Action.ALLOW, Protocol.TCP, "192.168.1.0/24", SSH));
        rules.append(new Rule(Action.DENY, Protocol.ANY, "192.168.1.0/24",
                Rule.MIN_PORT, Rule.MAX_PORT));
        // Added later by someone else; lands after the catch-all deny above.
        rules.append(new Rule(Action.ALLOW, Protocol.TCP, "192.168.1.50/32",
                PRINTER));

        Packet[] traffic = {
            new Packet(Protocol.TCP, "203.0.113.7", HTTPS),
            new Packet(Protocol.TCP, "192.168.1.20", SSH),
            new Packet(Protocol.TCP, "203.0.113.7", SSH),
            new Packet(Protocol.TCP, "192.168.1.20", TELNET),
            new Packet(Protocol.TCP, "192.168.1.50", PRINTER),
        };

        out.println("Initial rule set:");
        printRules(out, rules);
        out.println("Shadowed rules found: " + rules.shadowedCount());
        out.println();
        out.println("Traffic replay (before fix):");
        replay(out, rules, traffic);

        // Fix: move the printer rule above the catch-all deny.
        final int printerRule = 4;
        final int catchAllDeny = 3;
        rules.moveRule(printerRule, catchAllDeny);

        out.println();
        out.println("After moving rule " + printerRule + " to position "
                + catchAllDeny + ":");
        printRules(out, rules);
        out.println("Shadowed rules found: " + rules.shadowedCount());
        out.println();
        out.println("Traffic replay (after fix):");
        replay(out, rules, traffic);

        out.close();
    }
}
