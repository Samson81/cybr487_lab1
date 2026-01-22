"""Port scanning functionality
"""
import socket
from scapy.all import sr1, IP, TCP

def scan_ports(ip: str, timeout: int = 0.5) -> dict[int, str]:
    common_ports = {20: "FTP",
                    21: "FTP",
                    22: "SSH",
                    23: "Telnet",
                    25: "SMTP",
                    53: "DNS",
                    80: "HTTP",
                    110: "POP3",
                    119: "NNTP",
                    123: "NTP",
                    143: "IMAP",
                    161: "SNMP",
                    194: "IRC",
                    443: "HTTPS"
                    }
    open_ports = {}
    
    for port, protocol in common_ports.items():
        # Send SYN packet
        syn_packet = IP(dst=ip)/TCP(dport=port, flags="S")
        response = sr1(syn_packet, timeout=timeout, verbose=0)
        
        #print(f"    Checking port {port}...")
        
        # Check if we got SYN-ACK (port open)
        if response and response.haslayer(TCP):
            if response[TCP].flags == 0x12:  # SYN-ACK (0x12 = SA)
                open_ports[port] = protocol
       
    return open_ports
    
