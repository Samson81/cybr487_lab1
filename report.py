"""Display detailed scan results for discovered hosts
"""

import argparse
from custobj import Address_Info
from port_scanner import scan_ports  # New module you'll create
from traceroute import traceroute     # New module you'll create

def netscan_report(ip_list: dict[str, Address_Info.Address_Info], args: argparse.Namespace) -> None:
    """Display detailed information for each discovered IP
    
    Args:
        ip_list (dict[str, Address_Info.Address_Info]): The list of found IP addresses
        args (argparse.Namespace): The arguments passed into the analyzer
    """
    
    do_traceroute = args.traceroute is not None

    if args.portscan: # here is where portscan is run for now
        ip_list = scan_ports(ip_list, args.timeout) # Fills in open and closed ports
    
    for ip in ip_list:
        host_text = f"Host: {ip}"
        box_width = len(host_text) + 4
    
        print(f"\n┌{'─' * (box_width - 2)}┐")
        print(f"│ {host_text} │")
        print(f"└┬{'─' * (box_width - 3)}┘")
        print(f" │")
        
        # if args.portscan:
        
        #     #do the port scan
        #     prefix = ' ├─' if do_traceroute else ' └─'
        #     print(f"{prefix}[Port Scan]")
        #     port_results = scan_ports(args.ip, args.timeout)  #returns dict of open ports
        #     prefix = ' │   ' if do_traceroute else '     '
        #     for port, service in port_results.items():
        #         print(f"{prefix}Port {port}/tcp: OPEN ({service})")
        
        #do the traceroute if requested
        if do_traceroute:
            print(f" │")
            print(f" └─[Traceroute - {args.traceroute.upper()}]")
            hops = traceroute(ip, args)  #returns list of hops
            #for i, hop in enumerate(hops, 1):
            #   print(f"     {i:02}. {hop}")
                
    print()

def print_boxed_line(text, width, start: str = "   │ "):
    """Print text in a box with padding to match width"""
    padding = max(0, width - len(text))
    print(f"{start}{text}{' ' * padding} │")

def selfscan_report(listening_ports: list[dict]) -> None:
    """
    Generate a formatted report of listening ports
    """
    if not listening_ports:
        return "No listening ports found.\n"
    
    #sort by port number
    listening_ports.sort(key=lambda x: x['port'])

    #build header box
    header_text = f"Self Scan Report"
    header_width = len(header_text) + 4

    print(f"\n┌{'─' * (header_width - 2)}┐")
    print(f"│ {header_text} │")
    print(f"└┬{'─' * (header_width - 3)}┘")
    print(f" │")
    
    #build content box
    lines = []
    for port in listening_ports:
        pid_str = str(port['pid']) if port['pid'] else "N/A"
        process_str = port['process'] if port['process'] else "N/A"

        line = f"{port['port']:<8} {port['protocol']:<10} {port['address']:<18} {pid_str:<8} {process_str}"
        lines.append(line)

    #find the longest line
    content_width = max(len(line) for line in lines)

    print(f" │ ┌{'─' * content_width}──┐")

    #print column headers and separator
    header = f"{'PORT':<8} {'PROTOCOL':<10} {'ADDRESS':<18} {'PID':<8} {'PROCESS'}"
    print_boxed_line(header, content_width, " │ │ ")
    print(f" └─┤{'-' * content_width}--│")

    #print each line
    for line in lines:
        print_boxed_line(line, content_width)
    
    print(f"   │{'-' * content_width}--│")
    
    total = f"Total listening ports: {len(listening_ports)}"
    print_boxed_line(total, content_width)

    print(f"   └{'─' * content_width}──┘\n")
    
    
