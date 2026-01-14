'''
Function for scanning IP ranges with ICMP packets
'''

from scapy.all import *
import ipaddress

SCAN_TYPE = "tcp"

def scan(ip: str,
         timeout: int = 2) -> list[str]:
    '''
    scan performs an TCP packet scan on all ip addresses provided
    
    :param ip: The IP addresses in CIDR notation to scan.
    :type ip: str
    :param timeout: How long the scan should wait before timeout.
    :type timeout: int
    :return: A list of all IP addresses that responded to an ARP packet.
    :rtype: list[str]
    '''
    conf.verb = 0
    
    ips = ipaddress.IPv4Network(ip)
    packets = []

    ip_packet = IP()
    tcp_packet = TCP()

    tcp_packet.dport = 80
    tcp_packet.flags = "S"

    for ipaddr in ips.hosts():

        ip_packet.dst = str(ipaddr)
        packets.append(ip_packet/tcp_packet)

    ans, unans = sr(packets, timeout=timeout, verbose=False)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[IP].src) 

    return seen_ips