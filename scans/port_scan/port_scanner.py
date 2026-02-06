"""Port scanning functionality
"""
from scapy.all import *
from custobj import Address_Info
from utilities.utils import COMMON_PORTS
import random

def scan_ports(ip: dict[str, Address_Info.Address_Info],
               timeout: int | float = 0.5,
               ports: list[int] | None = None) -> None:
    """Scans all ports in the ports list or in the CUSTOM_PORTS variable

    Args:
        ip (dict[str, Address_Info.Address_Info]): The list of IPs to scan
        timeout (int | float = 0.5): The timeout for each packet in seconds
        ports (list[int] | None = None): The ports to scan if the list is custom.
    """
    random.seed(0)

    packets = []

    ips = []
    for i in ip.keys():
        ips.append(i)

    if ports == "":
        ports = COMMON_PORTS.keys()

    for port in ports: # Iterating over ports and IPs to create packets
        for _ in ips:
            ip_packet = IP()
            tcp_packet = TCP()
            
            ip_packet.dst = _
            
            tcp_packet.dport = port
            tcp_packet.sport = random.randint(37768, 65535)
            tcp_packet.flags = "S"

            packets.append(ip_packet/tcp_packet)
    
    if packets:
        ans, unans = sr(packets, timeout=timeout, verbose=0) # Send packets
    
    if packets:
        for query, resp in ans:
            if not resp.haslayer(TCP):
                continue
            
            port = resp[TCP].sport
            ip_addr = resp[IP].src

            if resp[TCP].flags == "SA": # If there is a SYN/ACK, that means the port is open
                ip[ip_addr].oports.append(port)

            elif resp[TCP].flags == "RA": # If there is a RST/ACK, that means the port is closed
                ip[ip_addr].cports.append(port)
