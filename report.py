"""Display detailed scan results for discovered hosts
"""

from port_scanner import scan_ports  # New module you'll create
from traceroute import traceroute     # New module you'll create

def display_results(ip_list: list[str],
                   protocol: str,
                   traceroute_type: str | None = None,
                   timeout: int = 2) -> None:
    """Display detailed information for each discovered IP"""
    
    for ip in ip_list:
        host_text = f"Host: {ip}"
        box_width = len(host_text) + 4
    
        print(f"\n┌{'─' * (box_width - 2)}┐")
        print(f"│ {host_text} │")
        print(f"└┬{'─' * (box_width - 3)}┘")
        print(f" │")
        
        #do the port scan
        prefix = ' ├─' if traceroute_type else ' └─'
        print(f"{prefix}[Port Scan]")
        port_results = scan_ports(ip, timeout)  #returns dict of open ports
        prefix = ' │   ' if traceroute_type else '     '
        for port, service in port_results.items():
            print(f"{prefix}Port {port}/tcp: OPEN ({service})")
        
        #do the traceroute if requested
        if traceroute_type:
            print(f" │")
            print(f" └─[Traceroute - {traceroute_type.upper()}]")
            hops = traceroute(ip, traceroute_type, timeout)  #returns list of hops
            for i, hop in enumerate(hops, 1):
                print(f"     {i:02}. {hop}")
                
    print()
