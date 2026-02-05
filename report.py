"""Display detailed scan results for discovered hosts
"""

import argparse
import textwrap
from custobj import Address_Info
from traceroute import traceroute
from utils import COMMON_PORTS
from parsing.port_parser import Port_Parse
from cve_search import search_exploitdb

BOLD = '\033[1m'
YELLOW = '\033[93m'
RED = '\033[91m'
GREEN = '\033[92m'
RESET = '\033[0m'

def netscan_report(network_map: dict[str, Address_Info.Address_Info],
                   args: argparse.Namespace) -> None:
    """Display detailed information for each discovered IP
    
    Args:
        network_map (dict[str, Address_Info.Address_Info]): The list of found IP addresses
        args (argparse.Namespace): The arguments passed into the analyzer
    """
    
    do_traceroute = args.traceroute is not None


    #sort IPs numerically by converting each octet to an integer
    sorted_ips = sorted(
        network_map.items(),
        key=lambda x: [int(part) for part in x[0].split('.')]
    )

    for idx, (target_ip, target_info) in enumerate(sorted_ips, 1):
        host_text = f"{idx:02d} │ Host: {target_ip}"
        box_width = len(host_text) + 4
        host_text = f"{BOLD}{idx:02d} │ Host: {target_ip}{RESET}"
    
        print(f"\n╭{'─' * (box_width - 2)}╮")
        print(f"│ {host_text} │")
        print(f"╰┬{'─' * (box_width - 3)}╯")
        
        #report on optional os detection
        if args.os:
            print(f" │")
            prefix = ' ├─' if do_traceroute or args.portscan is not None else ' ╰─'
            print(f" │ ╭──────────────────╮")
            print(f"{prefix}┤ {BOLD}Operating System{RESET} │")
            prefix = ' │ ' if do_traceroute or args.portscan is not None else '   '
            print(f"{prefix}╰┬─────────────────╯")
            
            os, conf = target_info.get_os_info()
            
            #set color
            if conf < 50:
                color = RED
            elif conf < 80:
                color = YELLOW
            else:
                color = GREEN
            
            if os is None: os = "Unknown"
            print(f"{prefix} ├─[System: {os}]")
            print(f"{prefix} ╰─[Confidence: {color}{conf}%{RESET}]")
        
        #report on optional port scan
        if args.portscan is not None:
            
            #draw scan name
            ps_name = 'Port'
            if args.service_scan:
                ps_name += r'/Service'
            if args.cve:
                ps_name += r'/CVE'
            ps_name += ' Scan'
            box_width = len(ps_name)
            
            print(f" │")
            prefix = ' ├─' if do_traceroute else ' ╰─'
            print(f" │ ╭─{'─' * (box_width)}─╮")
            print(f"{prefix}┤ {BOLD}{ps_name}{RESET} │")
            prefix = ' │ ' if do_traceroute else '   '
            print(f"{prefix}╰┬─{'─' * (box_width - 1)}─╯")
            
            if target_info.oports:
                ports = sorted(target_info.oports)
                for i, port in enumerate(ports):
                    if Port_Parse.all:
                        service = Port_Parse.get_service(port) 
                    else:
                        # If the services have not been filled
                        # out in Port_Parse for some reason
                        service = COMMON_PORTS.get(port, "Unkown")
                    
                    if args.service_scan:
                        if port in target_info.services.keys():
                            service = target_info.services[port]
                    
                    prefix2 = ' ╰─' if i == len(ports) - 1 else ' ├─'
                    print(f"{prefix}{prefix2}{BOLD}{GREEN}[Port {port}/tcp: OPEN]{RESET} ({service})")
                    
                    if args.cve and service and args.service_scan:
                        prefix2 = '    ' if i == len(ports) - 1 else ' │  '
                        indent = f"{prefix}{prefix2}"
                        
                        cve_info = search_exploitdb(service)
                        
                        for cve in cve_info:
                            print(f"{indent}‣ {RED}CVE #{cve['id']}{RESET} - "
                                  f"{cve['platform']} {cve['type']} vulnerability")
                                  
                            text = f"    {cve['description']}"
                            wrapped = textwrap.fill(text, width=80,
                                initial_indent=indent,
                                subsequent_indent=f"{indent}    ")
                            print(f"{wrapped}")
                            
                        if i != len(ports) - 1 and cve_info:
                            print(indent)
        
        #do the traceroute if requested
        if do_traceroute:
            tr_name = f"Traceroute - {args.traceroute.upper()}"
            box_width = len(tr_name)
            
            print(f" │")            
            print(f" │ ╭─{'─' * (box_width)}─╮")
            print(f" ╰─┤ {BOLD}{tr_name}{RESET} │")
            print(f"   ╰─┬{'─' * (box_width)}╯")
            print(f"    ╭┴─╮")           
             
            traceroute(target_info, args)
            
            print(f"    ╰──╯")
                
    print()

def print_boxed_line(text: str, width: int, start: str = "   │ ") -> None:
    """Print text in a box with padding to match width
    
    Args:
        text (str): The text to surround
        width (int): The max width for the data
        start (str = "   | "): The start of the box
    """
    padding = max(0, width - len(text))
    print(f"{start}{text}{' ' * padding} │")

def selfscan_report(listening_ports: list[dict]) -> None:
    """Generate a formatted report of listening ports

    Args:
        listening_ports (list[dict]): The ports that are currently being listened on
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
    
    
