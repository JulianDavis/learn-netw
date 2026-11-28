from netlab.checks import ping

TITLE = "Watching the wire with tcpdump"
REQUIRES = ["ip", "ping", "tcpdump"]


def build(net):
    h1 = net.node("h1")
    h2 = net.node("h2")
    net.link(h1, h2, a_ip="10.0.1.1/24", b_ip="10.0.1.2/24")


def checks(net, c):
    h1, h2 = net["h1"], net["h2"]
    c.expect("h1 can ping h2", lambda: ping(h1, "10.0.1.2"))
    c.section("From your capture on h2 (after flushing h1's neighbour table)")
    c.ask("Source MAC of the first frame h1 sent?", h1.mac("eth0"), kind="mac")
    c.ask("Destination MAC of that first frame?", "ff:ff:ff:ff:ff:ff", kind="mac")
    c.ask("EtherType of the ARP frames (hex)?", 0x0806, kind="hex")
    c.ask("Destination MAC of the ARP reply?", h1.mac("eth0"), kind="mac",
          hint="the reply is not broadcast")
    c.ask("EtherType of the frames carrying the ICMP echo (hex)?", 0x0800, kind="hex")
    c.ask("Length in bytes of the echo request frame, as tcpdump -e reports it?", 98, kind="int")
    c.ask("Does the capture include the Ethernet frame check sequence (yes/no)?", "no")
