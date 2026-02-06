"""Function for performing the network scan
"""

import argparse
from parsing.ip_parser import remove_ips, normalize_cidr
from scans.up_scan.ip_range_scan import Scan
from custobj import Address_Info
import ipaddress

def scan_network(args: argparse.Namespace) -> dict[str, Address_Info.Address_Info]:
    """The function to analyze the given network

    Args:
        args (argparse.Namespace): The command-line arguments passed into main

    Raises:
        ValueError: If the passed in IP address range is not valid

    Returns:
        dict[str, Address_Info.Address_Info]: The set of IP addresses that responded to the scan
    """

    normalized = normalize_cidr(args.ip)
    if not normalized:
        raise ValueError(f"{args.ip} is not a valid IPv4 range")

    ips = list(ipaddress.ip_network(normalized).hosts())

    if args.inverted_match:
        ips = remove_ips(args.inverted_match, ips)
    
    for _ in range(len(ips)):
        ips[_] = str(ips[_])

    scan_type = args.protocol if args.protocol else "arp"

    scanner = Scan(ips, timeout=args.timeout, scan_type=scan_type)

    return scanner.scan()
