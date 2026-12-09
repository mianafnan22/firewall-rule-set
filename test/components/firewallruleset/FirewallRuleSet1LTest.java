package components.firewallruleset;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

/**
 * JUnit test fixture for the kernel and Standard methods of
 * {@code FirewallRuleSet1L}.
 */
public class FirewallRuleSet1LTest {

    /**
     * Sample rule: allow HTTPS from anywhere.
     */
    private static final Rule HTTPS = new Rule(Action.ALLOW, Protocol.TCP,
            "0.0.0.0/0", 443);

    /**
     * Sample rule: allow SSH from the LAN.
     */
    private static final Rule SSH = new Rule(Action.ALLOW, Protocol.TCP,
            "192.168.1.0/24", 22);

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
     * Constructor ------------------------------------------------------------
     */

    /**
     * A new rule set is empty.
     */
    @Test
    public final void testConstructorIsEmpty() {
        FirewallRuleSet s = new FirewallRuleSet1L();
        assertEquals(0, s.size());
        assertEquals(createFromArgs(), s);
    }

    /*
     * addRule ----------------------------------------------------------------
     */

    /**
     * Adding to an empty set.
     */
    @Test
    public final void testAddRuleToEmpty() {
        FirewallRuleSet s = createFromArgs();
        FirewallRuleSet expected = createFromArgs(SSH);
        s.addRule(0, SSH);
        assertEquals(expected, s);
    }

    /**
     * Adding at the front of a nonempty set.
     */
    @Test
    public final void testAddRuleAtFront() {
        FirewallRuleSet s = createFromArgs(SSH, DNS);
        FirewallRuleSet expected = createFromArgs(HTTPS, SSH, DNS);
        s.addRule(0, HTTPS);
        assertEquals(expected, s);
    }

    /**
     * Adding in the middle of a nonempty set.
     */
    @Test
    public final void testAddRuleInMiddle() {
        FirewallRuleSet s = createFromArgs(SSH, DNS);
        FirewallRuleSet expected = createFromArgs(SSH, HTTPS, DNS);
        s.addRule(1, HTTPS);
        assertEquals(expected, s);
    }

    /**
     * Adding at the end of a nonempty set.
     */
    @Test
    public final void testAddRuleAtEnd() {
        FirewallRuleSet s = createFromArgs(SSH, DNS);
        FirewallRuleSet expected = createFromArgs(SSH, DNS, HTTPS);
        s.addRule(2, HTTPS);
        assertEquals(expected, s);
    }

    /**
     * Duplicate rules are allowed.
     */
    @Test
    public final void testAddRuleDuplicate() {
        FirewallRuleSet s = createFromArgs(SSH);
        FirewallRuleSet expected = createFromArgs(SSH, SSH);
        s.addRule(1, SSH);
        assertEquals(expected, s);
    }

    /*
     * removeRule -------------------------------------------------------------
     */

    /**
     * Removing the only rule leaves an empty set.
     */
    @Test
    public final void testRemoveRuleOnly() {
        FirewallRuleSet s = createFromArgs(SSH);
        FirewallRuleSet expected = createFromArgs();
        Rule removed = s.removeRule(0);
        assertEquals(SSH, removed);
        assertEquals(expected, s);
    }

    /**
     * Removing the first rule.
     */
    @Test
    public final void testRemoveRuleFront() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH, DNS);
        FirewallRuleSet expected = createFromArgs(SSH, DNS);
        Rule removed = s.removeRule(0);
        assertEquals(HTTPS, removed);
        assertEquals(expected, s);
    }

    /**
     * Removing a middle rule.
     */
    @Test
    public final void testRemoveRuleMiddle() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH, DNS);
        FirewallRuleSet expected = createFromArgs(HTTPS, DNS);
        Rule removed = s.removeRule(1);
        assertEquals(SSH, removed);
        assertEquals(expected, s);
    }

    /**
     * Removing the last rule.
     */
    @Test
    public final void testRemoveRuleEnd() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH, DNS);
        FirewallRuleSet expected = createFromArgs(HTTPS, SSH);
        Rule removed = s.removeRule(2);
        assertEquals(DNS, removed);
        assertEquals(expected, s);
    }

    /*
     * size -------------------------------------------------------------------
     */

    /**
     * Size of an empty set.
     */
    @Test
    public final void testSizeEmpty() {
        FirewallRuleSet s = createFromArgs();
        FirewallRuleSet expected = createFromArgs();
        assertEquals(0, s.size());
        assertEquals(expected, s);
    }

    /**
     * Size of a one-rule set.
     */
    @Test
    public final void testSizeOne() {
        FirewallRuleSet s = createFromArgs(DENY_LAN);
        FirewallRuleSet expected = createFromArgs(DENY_LAN);
        assertEquals(1, s.size());
        assertEquals(expected, s);
    }

    /**
     * Size of a multi-rule set.
     */
    @Test
    public final void testSizeMany() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH, DNS, DENY_LAN);
        FirewallRuleSet expected = createFromArgs(HTTPS, SSH, DNS, DENY_LAN);
        assertEquals(4, s.size());
        assertEquals(expected, s);
    }

    /*
     * Standard methods -------------------------------------------------------
     */

    /**
     * Clearing an empty set.
     */
    @Test
    public final void testClearEmpty() {
        FirewallRuleSet s = createFromArgs();
        s.clear();
        assertEquals(createFromArgs(), s);
    }

    /**
     * Clearing a nonempty set.
     */
    @Test
    public final void testClearNonEmpty() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH, DNS);
        s.clear();
        assertEquals(createFromArgs(), s);
    }

    /**
     * newInstance returns a new, empty set of the same type and leaves this
     * unchanged.
     */
    @Test
    public final void testNewInstance() {
        FirewallRuleSet s = createFromArgs(HTTPS, SSH);
        FirewallRuleSet expected = createFromArgs(HTTPS, SSH);
        FirewallRuleSet fresh = s.newInstance();
        assertNotSame(s, fresh);
        assertTrue(fresh instanceof FirewallRuleSet1L);
        assertEquals(createFromArgs(), fresh);
        assertEquals(expected, s);
    }

    /**
     * Transferring a nonempty set into an empty one.
     */
    @Test
    public final void testTransferFromIntoEmpty() {
        FirewallRuleSet s = createFromArgs();
        FirewallRuleSet source = createFromArgs(HTTPS, SSH);
        FirewallRuleSet expected = createFromArgs(HTTPS, SSH);
        s.transferFrom(source);
        assertEquals(expected, s);
        assertEquals(createFromArgs(), source);
    }

    /**
     * Transferring an empty set into a nonempty one.
     */
    @Test
    public final void testTransferFromEmptySource() {
        FirewallRuleSet s = createFromArgs(DNS);
        FirewallRuleSet source = createFromArgs();
        s.transferFrom(source);
        assertEquals(createFromArgs(), s);
        assertEquals(createFromArgs(), source);
    }

    /**
     * Transferring a nonempty set into a nonempty one replaces its rules.
     */
    @Test
    public final void testTransferFromNonEmptyIntoNonEmpty() {
        FirewallRuleSet s = createFromArgs(DNS, DENY_LAN);
        FirewallRuleSet source = createFromArgs(HTTPS);
        FirewallRuleSet expected = createFromArgs(HTTPS);
        s.transferFrom(source);
        assertEquals(expected, s);
        assertEquals(createFromArgs(), source);
    }

    /**
     * After a transfer, the two sets do not share state.
     */
    @Test
    public final void testTransferFromNoAliasing() {
        FirewallRuleSet s = createFromArgs();
        FirewallRuleSet source = createFromArgs(HTTPS);
        s.transferFrom(source);
        source.addRule(0, SSH);
        assertEquals(createFromArgs(HTTPS), s);
        assertEquals(createFromArgs(SSH), source);
    }
}
