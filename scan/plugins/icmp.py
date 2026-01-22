"""Function for scanning IP ranges with ICMP packets
"""

from scapy.all import *
import logging

# The string to put into the program to call this
SCAN_TYPE = "icmp"

def scan(ip: (str | list[str]),
         timeout: int = 2,
         flags: int = 8) -> list[str]:
    """Performs an ICMP packet scan on the provided IP range.

    Sends an ICMP Echo Request (or the chosen)

    Args:
        ip (str | list[str]): A string or list that contain the IP addresses to check
        timeout (int): The time in seconds to wait for a packet. Default 2
        flags (int): The ICMP type to send. Default Echo (8)

    Returns:
        list[str]: A list of the IP addresses that responded
    """
    conf.verb = 0
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    ip_packet = IP()
    icmp_packet = ICMP()

    ip_packet.dst = ip

    icmp_packet.type = flags

    packet = ip_packet/icmp_packet

    ans, unans = sr(packet, timeout=timeout, verbose=0)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[IP].src)

    return seen_ips