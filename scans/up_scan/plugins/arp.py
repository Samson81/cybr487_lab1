"""Function for scanning IP ranges with ARP packets
"""

from scapy.all import *
import logging

# The string to put into the program to call this
SCAN_TYPE = "arp"

def scan(ip: str | list[str],
         timeout: int = 2) -> list[str]:
    """Performs an ARP packet scan on the provided IP range.

    Sends an ARP "Who is at x.x.x.x? Tell y.y.y.y" packet to each IP address.

    Args:
        ip (str | list[str]): A string or list that contain the IP addresses to check
        timeout (int): The time in seconds to wait for a packet

    Returns:
        str: A list of the IP addresses that responded
    """
    conf.verb = 0
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    eth_packet = Ether()
    arp_packet = ARP()

    eth_packet.dst = 'ff:ff:ff:ff:ff:ff'
    arp_packet.pdst = ip
    arp_packet.op = 1

    packet = eth_packet/arp_packet

    ans, unans = srp(packet, timeout=timeout, verbose=0)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[ARP].psrc) # The source IP for the returned 'is-at' packet

    return seen_ips