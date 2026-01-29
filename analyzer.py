#! /usr/bin/env python

"""IP range scanning tool
"""

import os
import sys
import argparse
from netscan import scan_network
from selfscan import scan_self
from port_scanner import scan_ports
from report import netscan_report, selfscan_report
from visualizer import visualizer

def main(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """The main function for argparse.py

    Args:
        args (argparse.Namespace): The command-line arguments passed into main
        parse (argparse.ArgumentParser): The command-line argument parser
    """
    
    if args.ip is None and not args.selfscan:
        parser.print_help()
    
    try:
        #perform optional self scan
        if args.selfscan:
            results = scan_self()
            selfscan_report(results)
    
        #perform primary network scan
        if args.ip is not None:
            network_map = scan_network(args)
            
            #perform optional port scan
            if args.portscan:
                scan_ports(network_map, args.timeout)
                
            #report findings
            netscan_report(network_map, args)
            
            #perform optional network_map -> DOT visualizer here
            visualizer(network_map)
            
            #quick visualization of network_map structure
            if args.debug:
                print("\n[Network Map Contents]")
                for ip_str, addr_info in network_map.items():
                    print(f"  IP: {ip_str}")
                    print(f"    Object IP: {addr_info.ip()}")
                    print(f"    Open Ports: {addr_info.oports}")
                    print(f"    Closed Ports: {addr_info.cports}")
                    print(f"    Hops: {addr_info.hops}")
            
    except KeyboardInterrupt:
        print("\n\nExiting program...")
        sys.exit(0)

if __name__ == "__main__":
    #parse args
    parser = argparse.ArgumentParser(usage='%(prog)s [options]')
    parser.add_argument('-i', '--ip', help="The IP range to scan")
    parser.add_argument('-p', '--protocol',
    		help='The type of scan to perform. Default "arp"')
    parser.add_argument('-s', '--selfscan', action='store_true',
    		help="Scans the user's /proc system")
    parser.add_argument('-t', '--timeout', default=2, type=float,
    		help='The time in seconds to wait for a packet. Default 2 seconds')
    parser.add_argument('-ps', '--portscan', action='store_true',
            help='Perform a portscan')
    parser.add_argument('-tr', '--traceroute', choices=['icmp', 'tcp'],
			help='Perform traceroute on discovered hosts. Options: icmp, tcp')
    parser.add_argument('-trh', '--traceroutehops', default=30, type=int,
            help='Max number of hops for traceroute')
    parser.add_argument('-v', '--inverted-match', default=None,
            help='Takes in a file of IP addresses to NOT scan')
    parser.add_argument('-d', '--debug', action='store_true',
    		help="Show extra debug info")
                    
    #send args to main
    args = parser.parse_args()
    main(args, parser)
