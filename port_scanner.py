"""Port scanning functionality
"""
from scapy.all import *
from custobj import Address_Info
import random

def scan_ports(ip: dict[str, Address_Info.Address_Info], timeout: int | float = 0.5) -> dict[str, Address_Info.Address_Info]:
    random.seed(0)
    common_ports = {
        20: "FTP",
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        119: "NNTP",
        123: "NTP",
        135: "MSRPC",
        143: "IMAP",
        161: "SNMP",
        194: "IRC",
        443: "HTTPS",
        2179: "VMRDP"
    }
    packets = []

    ips = []
    for i in ip.keys():
        ips.append(i)

    for port, protocol in common_ports.items():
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

    return ip