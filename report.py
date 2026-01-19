"""Display detailed scan results for discovered hosts
"""

from port_scanner import scan_ports  # New module you'll create
from traceroute import traceroute     # New module you'll create

def display_results(ip_list: list[str], 
                   traceroute_type: str | None = None,
                   timeout: int = 2) -> None:
    """Display detailed information for each discovered IP"""
    
    for ip in ip_list:
        print(f"\n{'='*60}")
        print(f"Host: {ip}")
        print(f"{'='*60}")
        
        #do the port scan
        print("\n[Port Scan Results]")
        port_results = scan_ports(ip, timeout)  #returns dict of open ports
        for port, service in port_results.items():
            print(f"  Port {port}/tcp: OPEN ({service})")
        
        #do the traceroute if requested
        if traceroute_type:
            print(f"\n[Traceroute - {traceroute_type.upper()}]")
            hops = traceroute(ip, traceroute_type, timeout)  #returns list of hops
            for i, hop in enumerate(hops, 1):
                print(f"  {i}. {hop}")
