#! /usr/bin/env python
import argparse
from scapy.all import *
from scan.ip_range_scan import Scan
from ip_parser import normalize_cidr

#do the actual network analyzing, whatever that entails
def analyze(args):
	normalized = normalize_cidr(args.ip)
	scanner = Scan(normalized)
    results = scanner.scan()
    print("\nHere are all of the available IP addresses\n")
	for result in results:
	    print(f"{result}\n")
         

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
    
    #send args to main
    args = parser.parse_args()
    main(args)
