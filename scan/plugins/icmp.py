'''
Function for scanning IP ranges with ICMP packets
'''

from scapy.all import *

SCAN_TYPE = "icmp"

def scan(ip: str,
         timeout: int = 2) -> list[str]:
    '''
    scan performs an ICMP packet scan on all ip addresses provided
    
    :param ip: The IP addresses in CIDR notation to scan.
    :type ip: str
    :param timeout: How long the scan should wait before timeout.
    :type timeout: int
    :return: A list of all IP addresses that responded to an ARP packet.
    :rtype: list[str]
    '''
    ip_packet = IP()
    icmp_packet = ICMP()

    ip_packet.dst = ip

    packet = ip_packet/icmp_packet
    
    ans, unans = sr(packet, timeout=timeout, verbose=False)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[IP].src)

    return seen_ips