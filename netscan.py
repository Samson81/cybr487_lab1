"""Function for performing the network scan
"""

import os
import argparse
from ip_parser import normalize_cidr
from scan.ip_range_scan import Scan

def scan_network(args: argparse.Namespace) -> list[str]:
    """The function to analyze the given network

    Args:
        args (argparse.Namespace): The command-line arguments passed into main

    Raises:
        ValueError: If the passed in IP address range is not valid
    """
    try:
        term_size = os.get_terminal_size().columns
    except OSError:
        term_size = 80
    
    cols = term_size // 17 - 2

    normalized = normalize_cidr(args.ip)
    if not normalized:
        raise ValueError(f"{args.ip} is not a valid IPv4 range")

    scan_type = args.protocol if args.protocol else "arp"

    try:
        timeout = int(args.timeout)
    except ValueError:
        try:
            timeout = float(args.timeout) 
        except ValueError:
            timeout = 2

    scanner = Scan(normalized, timeout=timeout, scan_type=scan_type)
    return scanner.scan()
