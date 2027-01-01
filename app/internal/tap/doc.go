// Package tap implements a Linux-only userspace IPv4 NAT gateway backed by a
// TAP device and gVisor netstack. It is exposed through the client's "tap"
// configuration section:
//
//	tap:
//	  name: hytap0
//	  mtu: 1500
//	  timeout: 5m
//	  gateway:
//	    ipv4: 10.0.2.1
//	    prefixLength: 24
//	  tcpForwarding:
//	    - listen: 10.0.2.1:53
//	      remote: 1.1.1.1:53
//	  udpForwarding:
//	    - listen: 10.0.2.1:53
//	      remote: 1.1.1.1:53
//	      timeout: 1m
//
// The TAP interface is created without host addresses or host routes. Attach
// it to a bridge, VM, or container network, then configure clients statically
// with an address in the gateway subnet, the gateway as their default router,
// and an external DNS resolver. Alternatively, run a separate DHCP server on
// the same segment; remember to set DHCP option 3 (router) to the gateway IP
// and option 6 (DNS) to the desired resolver(s). ARP and pings to the gateway
// are answered locally; TCP and UDP to other unicast IPv4 destinations are
// forwarded through the Hysteria client. UDP flows expire after the configured
// idle timeout.
//
// Configured tcpForwarding/udpForwarding listeners are bound to the gateway IP
// and forward to fixed remote host:port destinations through Hysteria, just
// like a normal port-forward listener. The listen address must be gateway
// IPv4:port. Each entry is a raw TCP/UDP forwarder to its configured remote;
// for example, forwarding gateway IP port 53 to an upstream resolver can be
// used as a DNS server, and UDP forwarding requires UDP support on the Hysteria
// server (disableUDP: false). Traffic to other unicast IPv4 destinations is
// handled by the catch-all TCP/UDP forwarders.
//
// Manual verification (as root/CAP_NET_ADMIN):
//
//	# Start the Hysteria client with the tap: section above. Hysteria creates
//	# hytap0 and brings it up; attach it to a bridge, VM, or container network.
//	# Inside the attached client, configure it statically:
//	ip addr add 10.0.2.2/24 dev eth0
//	ip route add default via 10.0.2.1
//	echo 'nameserver 1.1.1.1' > /etc/resolv.conf
//	ping 10.0.2.1
//
// DHCP and IPv6 are intentionally not part of this package yet.
package tap
