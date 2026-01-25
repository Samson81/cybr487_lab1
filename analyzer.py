#! /usr/bin/env python

"""IP range scanning tool
"""

import os
import sys
import argparse
from netscan import scan_network
from selfscan import scan_self
from report import netscan_report, selfscan_report

def main(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """The main function for argparse.py

    Args:
        args (argparse.Namespace): The command-line arguments passed into main
        parse (argparse.ArgumentParser): The command-line argument parser
    """
    
    if args.ip is None and not args.selfscan:
        parser.print_help()
    
    try:
        if args.selfscan:
            results = scan_self()
            selfscan_report(results)
    
        if args.ip is not None:
            results = scan_network(args)
            netscan_report(results, args)
            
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
                    
    #send args to main
    args = parser.parse_args()
    main(args, parser)
