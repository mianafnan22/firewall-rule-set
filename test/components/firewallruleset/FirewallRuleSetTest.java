package components.firewallruleset;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * JUnit test fixture for the secondary and common methods of
 * {@code FirewallRuleSet}, implemented in {@code FirewallRuleSetSecondary}.
 */
public class FirewallRuleSetTest {

    /**
     * Sample rule: allow HTTPS from anywhere.
     */
    private static final Rule HTTPS = new Rule(Action.ALLOW, Protocol.TCP,
            "0.0.0.0/0", 443);

    /**
     * Sample rule: allow SSH from the LAN.
     */
    private static final Rule SSH_LAN = new Rule(Action.ALLOW, Protocol.TCP,
            "192.168.1.0/24", 22);

    /**
     * Sample rule: allow SSH from one admin host inside the LAN.
     */
    private static final Rule SSH_ADMIN = new Rule(Action.ALLOW, Protocol.TCP,
            "192.168.1.5/32", 22);

    /**
     * Sample rule: allow DNS from the LAN.
     */
    private static final Rule DNS = new Rule(Action.ALLOW, Protocol.UDP,
            "192.168.1.0/24", 53);

    /**
     * Sample rule: deny everything from the LAN.
     */
    private static final Rule DENY_LAN = new Rule(Action.DENY, Protocol.ANY,
            "192.168.1.0/24", 0, 65535);

    /**
     * Sample rule: allow web ports 80-443 from 10.0.0.0/8.
     */
    private static final Rule WEB_RANGE = new Rule(Action.ALLOW, Protocol.TCP,
            "10.0.0.0/8", 80, 443);

    /**
     * Sample rule: allow ports 400-500 from 10.0.0.0/8 (overlaps WEB_RANGE
     * partially).
     */
    private static final Rule PARTIAL_RANGE = new Rule(Action.ALLOW,
            Protocol.TCP, "10.0.0.0/8", 400, 500);

    /**
     * Packet: SSH from a LAN host.
     */
    private static final Packet LAN_SSH = new Packet(Protocol.TCP,
            "192.168.1.20", 22);

    /**
     * Packet: SSH from the admin host.
     */
    private static final Packet ADMIN_SSH = new Packet(Protocol.TCP,
            "192.168.1.5", 22);

    /**
     * Packet: telnet from a LAN host.
     */
    private static final Packet LAN_TELNET = new Packet(Protocol.TCP,
            "192.168.1.20", 23);

    /**
     * Packet: SSH from the internet.
     */
    private static final Packet WAN_SSH = new Packet(Protocol.TCP,
            "203.0.113.7", 22);

    /**
     * Packet: HTTPS from the internet.
     */
    private static final Packet WAN_HTTPS = new Packet(Protocol.TCP,
            "203.0.113.7", 443);

    /**
     * Creates a rule set containing {@code rules} in order.
     *
     * @param rules
     *            the rules to add
     * @return the new rule set
     */
    private static FirewallRuleSet createFromArgs(Rule... rules) {
        FirewallRuleSet set = new FirewallRuleSet1L();
        for (Rule rule : rules) {
            set.addRule(set.size(), rule);
        }
        return set;
    }

    /*
     * append -----------------------------------------------------------------
     */

    /**
     * Appending to an empty set.
     */
    @Test
    public final void testAppendEmpty() {
        FirewallRuleSet s = createFromArgs();
        s.append(HTTPS);
        assertEquals(createFromArgs(HTTPS), s);
    }

    /**
     * Appending to a nonempty set adds at the end.
     */
    @Test
    public final void testAppendNonEmpty() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN);
        s.append(DENY_LAN);
        assertEquals(createFromArgs(HTTPS, SSH_LAN, DENY_LAN), s);
    }

    /*
     * ruleAt -----------------------------------------------------------------
     */

    /**
     * Reading the only rule.
     */
    @Test
    public final void testRuleAtOnly() {
        FirewallRuleSet s = createFromArgs(DNS);
        assertEquals(DNS, s.ruleAt(0));
        assertEquals(createFromArgs(DNS), s);
    }

    /**
     * Reading the first rule restores the set.
     */
    @Test
    public final void testRuleAtFirst() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS);
        assertEquals(HTTPS, s.ruleAt(0));
        assertEquals(createFromArgs(HTTPS, SSH_LAN, DNS), s);
    }

    /**
     * Reading a middle rule restores the set.
     */
    @Test
    public final void testRuleAtMiddle() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS);
        assertEquals(SSH_LAN, s.ruleAt(1));
        assertEquals(createFromArgs(HTTPS, SSH_LAN, DNS), s);
    }

    /**
     * Reading the last rule restores the set.
     */
    @Test
    public final void testRuleAtLast() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS);
        assertEquals(DNS, s.ruleAt(2));
        assertEquals(createFromArgs(HTTPS, SSH_LAN, DNS), s);
    }

    /*
     * moveRule ---------------------------------------------------------------
     */

    /**
     * Moving a rule toward the end.
     */
    @Test
    public final void testMoveRuleForward() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS, DENY_LAN);
        s.moveRule(0, 2);
        assertEquals(createFromArgs(SSH_LAN, DNS, HTTPS, DENY_LAN), s);
    }

    /**
     * Moving a rule toward the front.
     */
    @Test
    public final void testMoveRuleBackward() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS, DENY_LAN);
        s.moveRule(3, 1);
        assertEquals(createFromArgs(HTTPS, DENY_LAN, SSH_LAN, DNS), s);
    }

    /**
     * Moving a rule to its own position leaves the set unchanged.
     */
    @Test
    public final void testMoveRuleSamePosition() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS);
        s.moveRule(1, 1);
        assertEquals(createFromArgs(HTTPS, SSH_LAN, DNS), s);
    }

    /**
     * Moving the first rule to the last position.
     */
    @Test
    public final void testMoveRuleFirstToLast() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN, DNS);
        s.moveRule(0, 2);
        assertEquals(createFromArgs(SSH_LAN, DNS, HTTPS), s);
    }

    /**
     * Moving the only rule.
     */
    @Test
    public final void testMoveRuleSingle() {
        FirewallRuleSet s = createFromArgs(DNS);
        s.moveRule(0, 0);
        assertEquals(createFromArgs(DNS), s);
    }

    /*
     * firstMatchIndex --------------------------------------------------------
     */

    /**
     * No rules means no match.
     */
    @Test
    public final void testFirstMatchIndexEmpty() {
        FirewallRuleSet s = createFromArgs();
        assertEquals(FirewallRuleSet.NO_MATCH, s.firstMatchIndex(LAN_SSH));
        assertEquals(createFromArgs(), s);
    }

    /**
     * Rules exist but none match.
     */
    @Test
    public final void testFirstMatchIndexNoMatch() {
        FirewallRuleSet s = createFromArgs(HTTPS, DNS);
        assertEquals(FirewallRuleSet.NO_MATCH, s.firstMatchIndex(WAN_SSH));
        assertEquals(createFromArgs(HTTPS, DNS), s);
    }

    /**
     * The first rule matches.
     */
    @Test
    public final void testFirstMatchIndexFirst() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN);
        assertEquals(0, s.firstMatchIndex(WAN_HTTPS));
        assertEquals(createFromArgs(HTTPS, SSH_LAN), s);
    }

    /**
     * Only the last rule matches.
     */
    @Test
    public final void testFirstMatchIndexLast() {
        FirewallRuleSet s = createFromArgs(HTTPS, DNS, SSH_LAN);
        assertEquals(2, s.firstMatchIndex(LAN_SSH));
        assertEquals(createFromArgs(HTTPS, DNS, SSH_LAN), s);
    }

    /**
     * Several rules match; the earliest is reported.
     */
    @Test
    public final void testFirstMatchIndexMultipleMatches() {
        FirewallRuleSet s = createFromArgs(DNS, SSH_ADMIN, SSH_LAN, DENY_LAN);
        assertEquals(1, s.firstMatchIndex(ADMIN_SSH));
        assertEquals(createFromArgs(DNS, SSH_ADMIN, SSH_LAN, DENY_LAN), s);
    }

    /*
     * evaluate ---------------------------------------------------------------
     */

    /**
     * An empty rule set applies the default-deny policy.
     */
    @Test
    public final void testEvaluateEmptyDefaultDeny() {
        FirewallRuleSet s = createFromArgs();
        assertEquals(Action.DENY, s.evaluate(WAN_HTTPS));
        assertEquals(createFromArgs(), s);
    }

    /**
     * A packet matching an ALLOW rule is allowed.
     */
    @Test
    public final void testEvaluateAllow() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN);
        assertEquals(Action.ALLOW, s.evaluate(LAN_SSH));
        assertEquals(createFromArgs(HTTPS, SSH_LAN), s);
    }

    /**
     * A packet matching a DENY rule is denied.
     */
    @Test
    public final void testEvaluateDeny() {
        FirewallRuleSet s = createFromArgs(SSH_LAN, DENY_LAN);
        assertEquals(Action.DENY, s.evaluate(LAN_TELNET));
        assertEquals(createFromArgs(SSH_LAN, DENY_LAN), s);
    }

    /**
     * A packet matching no rule falls through to the default.
     */
    @Test
    public final void testEvaluateNoMatchDefault() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH_LAN);
        assertEquals(FirewallRuleSet.DEFAULT_ACTION, s.evaluate(WAN_SSH));
        assertEquals(createFromArgs(HTTPS, SSH_LAN), s);
    }

    /**
     * The same rules in a different order give a different verdict.
     */
    @Test
    public final void testEvaluateOrderMatters() {
        FirewallRuleSet allowFirst = createFromArgs(SSH_LAN, DENY_LAN);
        FirewallRuleSet denyFirst = createFromArgs(DENY_LAN, SSH_LAN);
        assertEquals(Action.ALLOW, allowFirst.evaluate(LAN_SSH));
        assertEquals(Action.DENY, denyFirst.evaluate(LAN_SSH));
        assertEquals(createFromArgs(SSH_LAN, DENY_LAN), allowFirst);
        assertEquals(createFromArgs(DENY_LAN, SSH_LAN), denyFirst);
    }

    /*
     * isShadowed -------------------------------------------------------------
     */

    /**
     * The first rule can never be shadowed.
     */
    @Test
    public final void testIsShadowedFirstRule() {
        FirewallRuleSet s = createFromArgs(DENY_LAN, SSH_LAN);
        assertFalse(s.isShadowed(0));
        assertEquals(createFromArgs(DENY_LAN, SSH_LAN), s);
    }

    /**
     * A rule after a broader catch-all is shadowed.
     */
    @Test
    public final void testIsShadowedByCatchAll() {
        FirewallRuleSet s = createFromArgs(DENY_LAN, SSH_LAN);
        assertTrue(s.isShadowed(1));
        assertEquals(createFromArgs(DENY_LAN, SSH_LAN), s);
    }

    /**
     * A narrower network is shadowed by a broader one on the same port.
     */
    @Test
    public final void testIsShadowedNarrowerNetwork() {
        FirewallRuleSet s = createFromArgs(SSH_LAN, SSH_ADMIN);
        assertTrue(s.isShadowed(1));
        assertEquals(createFromArgs(SSH_LAN, SSH_ADMIN), s);
    }

    /**
     * A broader rule after a narrower one is not shadowed.
     */
    @Test
    public final void testIsShadowedBroaderAfterNarrower() {
        FirewallRuleSet s = createFromArgs(SSH_ADMIN, SSH_LAN);
        assertFalse(s.isShadowed(1));
        assertEquals(createFromArgs(SSH_ADMIN, SSH_LAN), s);
    }

    /**
     * Partially overlapping port ranges do not shadow.
     */
    @Test
    public final void testIsShadowedPartialOverlap() {
        FirewallRuleSet s = createFromArgs(WEB_RANGE, PARTIAL_RANGE);
        assertFalse(s.isShadowed(1));
        assertEquals(createFromArgs(WEB_RANGE, PARTIAL_RANGE), s);
    }

    /**
     * A duplicate rule is shadowed by its earlier copy.
     */
    @Test
    public final void testIsShadowedDuplicate() {
        FirewallRuleSet s = createFromArgs(DNS, DNS);
        assertTrue(s.isShadowed(1));
        assertEquals(createFromArgs(DNS, DNS), s);
    }

    /**
     * A shadowing rule several positions earlier is found.
     */
    @Test
    public final void testIsShadowedByNonAdjacentRule() {
        FirewallRuleSet s = createFromArgs(DENY_LAN, HTTPS, DNS, SSH_ADMIN);
        assertTrue(s.isShadowed(3));
        assertEquals(createFromArgs(DENY_LAN, HTTPS, DNS, SSH_ADMIN), s);
    }

    /**
     * Different protocols do not shadow each other.
     */
    @Test
    public final void testIsShadowedDifferentProtocol() {
        Rule udpSsh = new Rule(Action.ALLOW, Protocol.UDP, "192.168.1.0/24",
                22);
        FirewallRuleSet s = createFromArgs(udpSsh, SSH_LAN);
        assertFalse(s.isShadowed(1));
        assertEquals(createFromArgs(udpSsh, SSH_LAN), s);
    }

    /*
     * shadowedCount ----------------------------------------------------------
     */

    /**
     * An empty set has no shadowed rules.
     */
    @Test
    public final void testShadowedCountEmpty() {
        FirewallRuleSet s = createFromArgs();
        assertEquals(0, s.shadowedCount());
        assertEquals(createFromArgs(), s);
    }

    /**
     * A well-ordered set has no shadowed rules.
     */
    @Test
    public final void testShadowedCountNone() {
        FirewallRuleSet s = createFromArgs(SSH_ADMIN, SSH_LAN, DNS, DENY_LAN);
        assertEquals(0, s.shadowedCount());
        assertEquals(createFromArgs(SSH_ADMIN, SSH_LAN, DNS, DENY_LAN), s);
    }

    /**
     * Every rule after a catch-all that it covers is counted.
     */
    @Test
    public final void testShadowedCountSeveral() {
        FirewallRuleSet s = createFromArgs(HTTPS, DENY_LAN, SSH_LAN, DNS);
        assertEquals(2, s.shadowedCount());
        assertEquals(createFromArgs(HTTPS, DENY_LAN, SSH_LAN, DNS), s);
    }

    /*
     * equals -----------------------------------------------------------------
     */

    /**
     * Two empty sets are equal.
     */
    @Test
    public final void testEqualsBothEmpty() {
        assertEquals(createFromArgs(), createFromArgs());
    }

    /**
     * Same rules in the same order are equal.
     */
    @Test
    public final void testEqualsSameRules() {
        assertEquals(createFromArgs(HTTPS, SSH_LAN),
                createFromArgs(HTTPS, SSH_LAN));
    }

    /**
     * Same rules in a different order are not equal.
     */
    @Test
    public final void testEqualsDifferentOrder() {
        assertNotEquals(createFromArgs(HTTPS, SSH_LAN),
                createFromArgs(SSH_LAN, HTTPS));
    }

    /**
     * Sets of different sizes are not equal.
     */
    @Test
    public final void testEqualsDifferentSize() {
        assertNotEquals(createFromArgs(HTTPS), createFromArgs(HTTPS, DNS));
    }

    /**
     * A set equals itself.
     */
    @Test
    public final void testEqualsSelf() {
        FirewallRuleSet s = createFromArgs(HTTPS, DNS);
        assertTrue(s.equals(s));
    }

    /**
     * A set does not equal null or an object of another type.
     */
    @Test
    public final void testEqualsNullAndOtherType() {
        FirewallRuleSet s = createFromArgs(HTTPS);
        assertFalse(s.equals(null));
        assertFalse(s.equals("<ALLOW TCP from 0.0.0.0/0 to port 443>"));
    }

    /*
     * hashCode ---------------------------------------------------------------
     */

    /**
     * Equal sets have equal hash codes.
     */
    @Test
    public final void testHashCodeConsistentWithEquals() {
        FirewallRuleSet a = createFromArgs(HTTPS, SSH_LAN, DNS);
        FirewallRuleSet b = createFromArgs(HTTPS, SSH_LAN, DNS);
        assertEquals(a.hashCode(), b.hashCode());
        assertEquals(createFromArgs(HTTPS, SSH_LAN, DNS), a);
    }

    /*
     * toString ---------------------------------------------------------------
     */

    /**
     * An empty set prints as angle brackets.
     */
    @Test
    public final void testToStringEmpty() {
        assertEquals("<>", createFromArgs().toString());
    }

    /**
     * A one-rule set.
     */
    @Test
    public final void testToStringOne() {
        assertEquals("<ALLOW TCP from 0.0.0.0/0 to port 443>",
                createFromArgs(HTTPS).toString());
    }

    /**
     * A multi-rule set, including a port range.
     */
    @Test
    public final void testToStringMany() {
        FirewallRuleSet s = createFromArgs(SSH_LAN, DENY_LAN);
        assertEquals("<ALLOW TCP from 192.168.1.0/24 to port 22, "
                + "DENY ANY from 192.168.1.0/24 to ports 0-65535>",
                s.toString());
        assertEquals(createFromArgs(SSH_LAN, DENY_LAN), s);
    }
}
