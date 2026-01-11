#! /usr/bin/env python
import argparse
from scapy.all import *

#do the actual network analyzing, whatever that entails
def analyze(args):
    print(f"Analyzing {args.ip}")

#helper function for bad input\flags message
def print_usage():
    print("Usage: analyzer.py -i <target ip>")

#how robust is this analyzer going to be?
#if different args will send us to different functions then
#handle that here. If the program wont be that complex then
#we can just skip this part and analyze from the entry point i guess
def main(args):
    if args.ip is not None:
    	analyze(args)
    else:
        print_usage()

#1. Scan a given network, given as CIDR notation. ("192.0.0.0/24")
#2. Take command line input using flags.
#3. Generate a report to STDOUT.
if __name__ == "__main__":
    #parse args
    parser = argparse.ArgumentParser()
    parser.add_argument('-i', '--ip')
    
    #send args to main
    args = parser.parse_args()
    main(args)
