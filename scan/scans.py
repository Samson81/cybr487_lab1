'''
Functions for scanning IP ranges with specific packets
'''

from scapy.all import *

def scan_arp(ip: str,
             timeout: int = 2) -> list[str]:
    '''
    scan_arp performs an ARP packet scan on all ip
    
    :param ip: The IP addresses in CIDR notation to scan.
    :type ip: str
    :param timeout: How long the scan should wait before timeout.
    :type timeout: int
    :return: A list of all IP addresses that responded to an ARP packet.
    :rtype: list[str]
    '''
    eth_packet = Ether()
    arp_packet = ARP()

    eth_packet.dst = 'ff:ff:ff:ff:ff:ff'
    arp_packet.pdst = ip
    arp_packet.op = 1

    packet = eth_packet/arp_packet

    ans, unans = srp(packet, timeout=timeout, verbose=False)
    seen_ips = []

    for pack in ans:
        seen_ips.append(pack.answer[ARP].psrc) # The source IP for the returned 'is-at' packet 

    return seen_ips

