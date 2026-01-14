#! /usr/bin/env python
import argparse
from scapy.all import *
from scan.ip_range_scan import Scan
from ip_parser import normalize_cidr
import os

#do the actual network analyzing, whatever that entails
def analyze(args):
    term_size = os.get_terminal_size().columns
    cols = term_size // 17 - 2

    normalized = normalize_cidr(args.ip)
    scan_type = args.scan if args.scan else "arp"
    timeout = int(args.timeout) if args.timeout else 2
    
    scanner = Scan(normalized, timeout=timeout, scan_type=scan_type)
    results = scanner.scan()

    while len(results) % cols != 0:
        results.append('') # Padding out for the final line
    print(len(results))
    

    print("\nHere are all of the available IP addresses")
    print('+-----------------' * cols + '+')

    for i in range(len(results) // cols):
        row = [results[x] for x in range(i * cols, i * cols + cols)] # Creates the rows of IP addresses

        print("| " + " | ".join(f"{j:<15}" for j in row) + " |") # Dislays the rows in a nice table
        print('+-----------------' * cols + '+')
         

#helper function for bad input\flags message
def print_usage():
    print("Usage: analyzer.py -i <target ip>")

def main(args):
    if args.ip is not None:
        analyze(args)
    else:
        print_usage()

if __name__ == "__main__":
    #parse args
    parser = argparse.ArgumentParser()
    parser.add_argument('-i', '--ip')
    parser.add_argument('-s', '--scan')
    parser.add_argument('-t', '--timeout')
    
    #send args to main
    args = parser.parse_args()
    main(args)
