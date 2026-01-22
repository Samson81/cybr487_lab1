"""Function for scanning IP ranges with ICMP packets
"""

from scapy.all import *
import logging

# The string to put into the program to call this
SCAN_TYPE = "tcp"

def scan(ip: (str | list[str]),
         timeout: int = 2,
         port: int = 80,
         flags: str = "S") -> list[str]:
    """Performs a TCP packet scan on the provided IP range.

    Sends a TCP packet with the following fields:
     - port: 80 (or the chosen port)
     - flags: SYN (or the chosen flag)

    Args:
        ip (str | list[str]): A string or list that contain the IP addresses to check
        timeout (int): The time in seconds to wait for a packet
        port (int): The destination port to send the TCP packet to
        flags (str): The TCP flags to set in the packet     
    Returns:
        list[str]: A list of the IP addresses that responded
    """
    conf.verb = 0
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

    ip_packet = IP()
    tcp_packet = TCP()

    ip_packet.dst = ip

    tcp_packet.dport = port
    tcp_packet.flags = flags

    packet = ip_packet/tcp_packet

    ans, unans = sr(packet, timeout=timeout, verbose=0)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[IP].src)

    return seen_ips