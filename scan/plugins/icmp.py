"""Function for scanning IP ranges with ICMP packets
"""

from scapy.all import IP, ICMP, sr, conf

SCAN_TYPE = "icmp"

def scan(ip: (str | list[str]),
         timeout: int = 2) -> list[str]:
    """Performs an ICMP packet scan on the provided IP range.

    Args:
        ip (str | list[str]): A string or list that contain the IP addresses to check
        timeout (int): The time in seconds to wait for a packet

    Returns:
        list[str]: A list of the IP addresses that responded
    """
    conf.verb = 0

    ip_packet = IP()
    icmp_packet = ICMP()

    ip_packet.dst = ip

    packet = ip_packet/icmp_packet

    ans, unans = sr(packet, timeout=timeout, verbose=False)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[IP].src)

    return seen_ips