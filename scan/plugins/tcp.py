"""Function for scanning IP ranges with ICMP packets
"""

from scapy.all import IP, TCP, conf, sr

SCAN_TYPE = "tcp"

def scan(ip: (str | list[str]),
         timeout: int = 2) -> list[str]:
    """Performs a TCP packet scan on the provided IP range.

    Args:
        ip (str | list[str]): A string or list that contain the IP addresses to check
        timeout (int): The time in seconds to wait for a packet

    Returns:
        list[str]: A list of the IP addresses that responded
    """
    conf.verb = 0
    print("**WARNING**: This scan is usually not very fast.")

    ip_packet = IP()
    tcp_packet = TCP()

    ip_packet.dst = ip

    tcp_packet.dport = 80
    tcp_packet.flags = "S"

    packet = ip_packet/tcp_packet

    ans, unans = sr(packet, timeout=timeout, verbose=False)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[IP].src)

    return seen_ips