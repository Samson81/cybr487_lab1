"""Port scanning functionality
"""
import socket


def scan_ports(ip: str, timeout: int = 2) -> list[str]:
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
    open_ports = []
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.settimeout(timeout)
    
    for port, protocol in common_ports:
        
        result = client_socket.connect_ex(ip, port)
        if result == 0:
            open_ports.append(f"{port}: {protocol}")

            
       
    return open_ports


    
    
   




