"""Port scanning functionality
"""
from scapy.all import *
from custobj import Address_Info
from utils import COMMON_PORTS
import random

def scan_ports(ip: dict[str, Address_Info.Address_Info],
               timeout: int | float = 0.5,
               ports: list[int] | None = None) -> None:
    random.seed(0)

    packets = []

    ips = []
    for i in ip.keys():
        ips.append(i)

    if ports is None:
        ports = COMMON_PORTS.keys()

    for port in ports:
        for _ in ips:
            ip_packet = IP()
            tcp_packet = TCP()
            
            ip_packet.dst = _
            
            tcp_packet.dport = port
            tcp_packet.sport = random.randint(37768, 65535)
            tcp_packet.flags = "S"

            packets.append(ip_packet/tcp_packet)
    
    ans, unans = sr(packets, timeout=timeout, verbose=0) # Send packets
    
    for query, resp in ans:
        if not resp.haslayer(TCP):
            continue
        
        port = resp[TCP].sport
        ip_addr = resp[IP].src

        if resp[TCP].flags == "SA":
            ip[ip_addr].oports.append(port)

        elif resp[TCP].flags == "RA":
            ip[ip_addr].cports.append(port)
