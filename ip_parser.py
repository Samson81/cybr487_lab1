#! /usr/bin/env python
import argparse
from scapy.all import *
import ipaddress

#do the actual network analyzing, whatever that entails


#1. Scan a given network, given as CIDR notation. ("192.0.0.0/24")
#2. Take command line input using flags.
#3. Generate a report to STDOUT.
    #parse args

def normalize_cidr(ip_input):
    try:
        network = ipaddress.ip_network(ip_input, strict=False)
        return str(network)
    
    except ValueError:
        pass 
    
    parts = ip_input.split('.')

    while len(parts) < 4:
        parts.append('0')
    
    for part in parts:
        try:
            octet = int(part)

            if octet <0 or octet > 255:
                return None
                
        except ValueError:
            return None
            
        
    
    original_parts = len(ip_input.split('.'))
    prefix_map = {
        1: 8,
        2: 16,
        3: 24,
        4: 32
    }

    prefix = prefix_map.get(original_parts, 32)

    full_ip = '.'.join(parts)
    print(full_ip)
    

    try:
        network = ipaddress.ip_network(f"{full_ip}/{prefix}", strict = False)
        return str(network)
    except ValueError:
        return None
    
def main():
    running = True  
    print("=" * 50)
    print("IP Address to CIDR Notation Converter")
    print("=" * 50)
    print("\nEnter IP addresses in various formats:")
    print("  - Single octet: 192")
    print("  - Two octets: 192.168")
    print("  - Three octets: 192.168.1")
    print("  - Full IP: 192.168.1.1")
    print("  - Already CIDR: 192.168.1.0/24")
    print("\nType 'quit' or 'exit' to stop.\n")
    
    while True:
        try:
            user_input = input("\nEnter IP Address: ").strip()

            if not user_input:
                print("Empty input detected")
                break

            parts = user_input.split('.')
            should_exit = False
            
            for part in parts:
                try:
                    octet = int(part)
                    
                    # Check if octet is negative
                    if octet < 00:
                        print(f"\n✗ Error: Octet '{octet}' is negative (must be 0-255).")
                        print("Exiting program...\n")
                        should_exit = True
                        break
                    
                    # Check if octet is too large
                    elif octet > 255:
                        print(f"\n✗ Error: Octet '{octet}' is too large (must be 0-255).")
                        print("Exiting program...\n")
                        should_exit = True
                        break
                        
                except ValueError:
                   
                    continue
            
            # If we found an invalid octet, exit the program
            if should_exit:
                break
            
            result = normalize_cidr(user_input)
            if result:
                print(f"Normalized: {result}\n")
                break
            else:
                print(f" Invalid IP address format.\n")
                
                   
        except KeyboardInterrupt:
            # Handle Ctrl+C gracefully
            print("\n\nInterrupted by user. Goodbye!")
            break
        except Exception as e:
            # Catch any unexpected errors
            print(f"✗ An error occurred: {e}\n")

if __name__ == "__main__":
    main()