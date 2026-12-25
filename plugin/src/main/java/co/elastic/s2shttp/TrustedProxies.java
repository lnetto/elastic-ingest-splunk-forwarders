package co.elastic.s2shttp;

import org.elasticsearch.common.network.InetAddresses;
import org.elasticsearch.core.Tuple;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * The proxies whose X-Forwarded-For is believed, from {@code splunk_forwarders.trusted_proxies}: addresses
 * and CIDR blocks. Anyone can send the header; only what a listed proxy wrote says where a request came from.
 */
final class TrustedProxies {

    /** One address (a prefix as long as the address) or block. */
    private record Block(byte[] address, int prefix) {
        boolean contains(byte[] a) {
            if (a.length != address.length) {
                return false;
            }
            for (int bit = 0; bit < prefix; bit += 8) {
                int mask = prefix - bit >= 8 ? 0xff : 0xff << (8 - (prefix - bit)) & 0xff;
                if ((a[bit / 8] & mask) != (address[bit / 8] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }

    private volatile List<Block> blocks = List.of();

    void set(List<String> entries) {
        blocks = parse(entries);
    }

    /** Rejects a bad PUT _cluster/settings up front: every entry is an IP address or a CIDR block, never a host name. */
    static void validate(List<String> entries) {
        parse(entries);
    }

    private static List<Block> parse(List<String> entries) {
        List<Block> blocks = new ArrayList<>(entries.size());
        for (String entry : entries) {
            String e = entry.trim();
            try {
                if (e.indexOf('/') >= 0) {
                    Tuple<InetAddress, Integer> cidr = InetAddresses.parseCidr(e);
                    blocks.add(new Block(cidr.v1().getAddress(), cidr.v2()));
                } else {
                    byte[] address = bytes(InetAddresses.forString(e));
                    blocks.add(new Block(address, address.length * 8));
                }
            } catch (IllegalArgumentException ex) {
                throw new IllegalArgumentException("splunk_forwarders.trusted_proxies: [" + S2SDecoder.printable(e)
                    + "] is not an IP address or a CIDR block (10.0.0.0/8, 2001:db8::/32)");
            }
        }
        return List.copyOf(blocks);
    }

    /** The address's bytes; an IPv4 address written as IPv6 (::ffff:a.b.c.d) as the IPv4 address it is. */
    private static byte[] bytes(InetAddress address) {
        byte[] b = address.getAddress();
        if (b.length == 16) {
            for (int i = 0; i < 10; i++) {
                if (b[i] != 0) {
                    return b;
                }
            }
            if (b[10] == (byte) 0xff && b[11] == (byte) 0xff) {
                return new byte[] { b[12], b[13], b[14], b[15] };
            }
        }
        return b;
    }

    /** Whether this address, as text, is one of the proxies. Never throws: what isn't an address isn't trusted. */
    boolean contains(String address) {
        List<Block> blocks = this.blocks;
        if (blocks.isEmpty() || address == null || InetAddresses.isInetAddress(address) == false) {
            return false;
        }
        byte[] a = bytes(InetAddresses.forString(address));
        for (Block b : blocks) {
            if (b.contains(a)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Where the request came from, always an IP address or "" (it is indexed as network.forwarded_ip, an ip
     * field). The direct peer, unless that is a trusted proxy: then the X-Forwarded-For entry that the
     * right-most trusted proxy added, which is the right-most entry not itself a trusted proxy. Entries to
     * its left come from the client and say nothing. An entry that isn't an address (proxies may write
     * "unknown") ends the search at the peer.
     */
    String clientAddress(String xff, String peer) {
        if (xff != null && contains(peer)) {
            String[] entries = xff.split(",", -1);
            for (int i = entries.length - 1; i >= 0; i--) {
                String entry = address(entries[i]);
                if (entry == null) {
                    break;
                }
                if (contains(entry) == false) {
                    return entry;
                }
            }
        }
        return peer == null ? "" : peer;
    }

    /** An X-Forwarded-For entry without its port ("a.b.c.d:port", "[v6]:port"), or null if it isn't an IP address. */
    private static String address(String entry) {
        String a = entry.trim();
        if (a.startsWith("[") && a.indexOf(']') > 0) {
            a = a.substring(1, a.indexOf(']')); // [v6]:port
        } else if (a.indexOf(':') > 0 && a.indexOf(':') == a.lastIndexOf(':')) {
            a = a.substring(0, a.indexOf(':')); // v4:port
        }
        return InetAddresses.isInetAddress(a) ? a : null;
    }
}
