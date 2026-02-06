"""Display detailed scan results for discovered hosts
"""

import argparse
import textwrap
from custobj.Address_Info import Address_Info
from scans.traceroute_scan.traceroute import traceroute
from utilities.utils import COMMON_PORTS
from parsing.port_parser import Port_Parse
from scans.cve_scan.cve_search import search_exploitdb
from custom.threads.CustomThread import THREAD_DONE
import time
from report.all import *


colors = {
'BOLD': '\033[1m',
'YELLOW': '\033[93m',
'RED': '\033[91m',
'GREEN': '\033[92m',
'RESET': '\033[0m'
}

def netscan_report(network_map: dict[str, Address_Info],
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

    THREAD_DONE.set() # Set event for loading bar to stop
    time.sleep(1) # Make sure it finishes

    for idx, (target_ip, target_info) in enumerate(sorted_ips, 1):
        print_host(idx, target_ip, colors)
        
        #report on optional os detection
        if args.os:
            print_os(do_traceroute, args.portscan, target_info, colors)
        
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
            print(f"{prefix}┤ {colors['BOLD']}{ps_name}{colors['RESET']} │")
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
                    print(f"{prefix}{prefix2}{colors['BOLD']}{colors['GREEN']}[Port {port}/tcp: OPEN]{colors['RESET']} ({service})")
                    
                    if args.cve and service and args.service_scan:
                        prefix2 = '    ' if i == len(ports) - 1 else ' │  '
                        indent = f"{prefix}{prefix2}"
                        
                        cve_info = search_exploitdb(service)
                        
                        for cve in cve_info:
                            print(f"{indent}‣ {colors['RED']}CVE #{cve['id']}{colors['RESET']} - "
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
            print(f" ╰─┤ {colors['BOLD']}{tr_name}{colors['RESET']} │")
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
    
    
