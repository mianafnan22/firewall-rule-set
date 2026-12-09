import components.firewallruleset.Action;
import components.firewallruleset.FirewallRuleSet;
import components.firewallruleset.FirewallRuleSet1L;
import components.firewallruleset.Packet;
import components.firewallruleset.Protocol;
import components.firewallruleset.Rule;
import components.map.Map;
import components.map.Map1L;
import components.sequence.Sequence;
import components.sequence.Sequence1L;
import components.simplewriter.SimpleWriter;
import components.simplewriter.SimpleWriter1L;

/**
 * Use case 2: {@code FirewallRuleSet} as part of the representation of a
 * larger component. A {@code ZoneFirewall} splits a network into named zones
 * (e.g., LAN, DMZ), keeps a separate rule set protecting each zone, and logs
 * every packet it blocks.
 *
 * @convention [every value in $this.policies is a FirewallRuleSet not
 *             referenced by any other value] and [every entry of
 *             $this.blockLog names a key of $this.policies]
 * @correspondence this.zones = $this.policies and this.log = $this.blockLog
 */
public final class ZoneFirewall {

    /**
     * Port for HTTP.
     */
    private static final int HTTP = 80;

    /**
     * Port for HTTPS.
     */
    private static final int HTTPS = 443;

    /**
     * Port for SSH.
     */
    private static final int SSH = 22;

    /**
     * Port for PostgreSQL.
     */
    private static final int POSTGRES = 5432;

    /**
     * Rule set protecting each zone, keyed by zone name.
     */
    private Map<String, FirewallRuleSet> policies;

    /**
     * Description of every blocked packet, oldest first.
     */
    private Sequence<String> blockLog;

    /**
     * Creates a firewall with no zones and an empty log.
     */
    public ZoneFirewall() {
        this.policies = new Map1L<>();
        this.blockLog = new Sequence1L<>();
    }

    /**
     * Adds a zone with an empty (default-deny) rule set.
     *
     * @param zone
     *            the name of the new zone
     * @updates this.zones
     * @requires zone is not already a zone of this
     * @ensures this.zones = #this.zones union {(zone, <>)}
     */
    public void addZone(String zone) {
        assert zone != null : "Violation of: zone is not null";
        assert !this.policies.hasKey(zone) : "Violation of: zone is new";
        this.policies.add(zone, new FirewallRuleSet1L());
    }

    /**
     * Appends a rule to the rule set protecting {@code zone}.
     *
     * @param zone
     *            the zone to protect
     * @param rule
     *            the rule to append
     * @updates this.zones
     * @requires zone is a zone of this and rule /= null
     * @ensures [rule is appended to the rule set of zone]
     */
    public void addRule(String zone, Rule rule) {
        assert this.policies.hasKey(zone) : "Violation of: zone exists";
        this.policies.value(zone).append(rule);
    }

    /**
     * Decides whether {@code packet} may enter {@code zone}, logging it if it
     * is blocked.
     *
     * @param zone
     *            the destination zone
     * @param packet
     *            the incoming packet
     * @return true iff the zone's rule set allows the packet
     * @updates this.log
     * @requires zone is a zone of this and packet /= null
     * @ensures admit = [zone's rule set evaluates packet to ALLOW] and
     *          if admit then this.log = #this.log else
     *          this.log = #this.log * <[description of zone and packet]>
     */
    public boolean admit(String zone, Packet packet) {
        assert this.policies.hasKey(zone) : "Violation of: zone exists";
        boolean allowed = this.policies.value(zone)
                .evaluate(packet) == Action.ALLOW;
        if (!allowed) {
            this.blockLog.add(this.blockLog.length(), zone + ": " + packet);
        }
        return allowed;
    }

    /**
     * Reports the number of shadowed rules across all zones.
     *
     * @param zones
     *            names of the zones to audit
     * @return total shadowed rules in the given zones
     * @requires [every entry of zones is a zone of this]
     * @ensures auditShadowed = [sum of shadowedCount over the given zones]
     */
    public int auditShadowed(String[] zones) {
        int total = 0;
        for (String zone : zones) {
            assert this.policies.hasKey(zone) : "Violation of: zone exists";
            total += this.policies.value(zone).shadowedCount();
        }
        return total;
    }

    /**
     * Reports the number of blocked packets so far.
     *
     * @return |this.log|
     * @ensures blockedCount = |this.log|
     */
    public int blockedCount() {
        return this.blockLog.length();
    }

    /**
     * Reports one entry of the block log.
     *
     * @param pos
     *            position in the log
     * @return the log entry
     * @requires 0 <= pos < |this.log|
     * @ensures <blockedEntry> = this.log[pos, pos+1)
     */
    public String blockedEntry(int pos) {
        return this.blockLog.entry(pos);
    }

    /**
     * Main method demonstrating a LAN / DMZ / database segmentation.
     *
     * @param args
     *            the command line arguments
     */
    public static void main(String[] args) {
        SimpleWriter out = new SimpleWriter1L();
        final String lan = "LAN";
        final String dmz = "DMZ";
        final String db = "DB";

        ZoneFirewall firewall = new ZoneFirewall();
        firewall.addZone(lan);
        firewall.addZone(dmz);
        firewall.addZone(db);

        // Public web server lives in the DMZ.
        firewall.addRule(dmz, new Rule(Action.ALLOW, Protocol.TCP,
                "0.0.0.0/0", HTTP));
        firewall.addRule(dmz, new Rule(Action.ALLOW, Protocol.TCP,
                "0.0.0.0/0", HTTPS));
        firewall.addRule(dmz, new Rule(Action.ALLOW, Protocol.TCP,
                "10.0.0.0/24", SSH));
        // Only the DMZ web server may reach the database.
        firewall.addRule(db, new Rule(Action.ALLOW, Protocol.TCP,
                "172.16.0.10/32", POSTGRES));
        // LAN accepts SSH only from the admin subnet.
        firewall.addRule(lan, new Rule(Action.ALLOW, Protocol.TCP,
                "10.0.0.0/28", SSH));

        String[] zoneOf = { dmz, dmz, db, db, lan, lan };
        Packet[] traffic = {
            new Packet(Protocol.TCP, "198.51.100.4", HTTPS),
            new Packet(Protocol.TCP, "198.51.100.4", SSH),
            new Packet(Protocol.TCP, "172.16.0.10", POSTGRES),
            new Packet(Protocol.TCP, "198.51.100.4", POSTGRES),
            new Packet(Protocol.TCP, "10.0.0.3", SSH),
            new Packet(Protocol.UDP, "10.0.0.3", SSH),
        };

        out.println("Traffic:");
        for (int i = 0; i < traffic.length; i++) {
            String zone = zoneOf[i];
            String verdict = "BLOCK";
            if (firewall.admit(zone, traffic[i])) {
                verdict = "PASS ";
            }
            out.println("  " + verdict + " into " + zone + ": " + traffic[i]);
        }

        out.println();
        out.println("Block log (" + firewall.blockedCount() + " entries):");
        for (int i = 0; i < firewall.blockedCount(); i++) {
            out.println("  " + firewall.blockedEntry(i));
        }
        out.println("Shadowed rules across zones: "
                + firewall.auditShadowed(new String[] { lan, dmz, db }));
        out.close();
    }
}
