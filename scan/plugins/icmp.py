"""Function for scanning IP ranges with ICMP packets
"""

from scapy.all import IP, ICMP, sr, conf

SCAN_TYPE = "icmp"

def scan(ip: str,
         timeout: int = 2) -> list[str]:
    """Performs an ICMP packet scan on the provided IP range.

    Args:
        ip: A string or list that contain the IP addresses to check

    Returns:
        A list of the IP addresses that responded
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