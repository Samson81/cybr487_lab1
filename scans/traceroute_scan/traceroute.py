"""Traceroute functionality using ICMP or TCP packets
"""

from scapy.all import *
import time
from argparse import Namespace
from custobj import Address_Info
import random

#shut scapy up
conf.verb = 0

RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

def traceroute(target_info: Address_Info.Address_Info,
               args: Namespace) -> None:
    """Perform traceroute to target IP using ICMP or TCP
    
    Args:
        target_info: Address_Info object to populate with hop data
        args (argparse.Namespace): The arguments passed into the analyzer

    """
    if args.traceroute.lower() == 'icmp':
        hops = _traceroute(target_info.ip(), args.timeout, args.traceroutehops, True)
    elif args.traceroute.lower() == 'tcp':
        hops = _traceroute(target_info.ip(), args.timeout, args.traceroutehops, False)
    
    for hop in hops:
        target_info.add_hop(hop[0], hop[1])

def _traceroute(target_ip: str,
                    timeout: int,
                    max_hops: int,
                    icmp: bool) -> list[str]:
    """Perform Either ICMP or TCP traceroute
    
    Uses ICMP Echo Request packets or TCP SYN packets with incrementing TTL values.
    Each hop is probed 3 times to handle packet loss.
    
    Args:
        target_ip (str): Destination IP address
        timeout (int): Timeout for each probe
        max_hops (int): Maximum hops to try
        icmp (bool): Whether the traceroute is ICMP or TCP
        
    Returns:
        list[str]: Formatted hop information
    """
    hops = []
    reached_destination = False
    if icmp:
        probe = probe_hop_icmp
    else:
        probe = probe_hop_tcp
    
    for ttl in range(1, max_hops + 1):
        hop_info = probe(target_ip, ttl, timeout)
            
        if hop_info['ip'] is None:
            hops.append((hop_info['ip_display'], hop_info['avg_rtt']))
        else:
            hops.append((hop_info['ip'], hop_info['avg_rtt']))
           
        #set color
        if hops[-1][1] == -1:
            color = RED
        elif hops[-1][1] > 100:
            color = YELLOW
        else:
            color = ''
            
        print(f"    │ {ttl:02}. {color}{hops[-1][0]} ", end="")
        if hops[-1][1] == -1:
            print(f"(Request Timed Out){RESET}")
        else:
            print(f"({hops[-1][1]:.2f} ms){RESET}")
            
        #cjeck if we reached the destination
        if hop_info['ip'] == target_ip:
            reached_destination = True
            break
    
    if not reached_destination and ttl == max_hops:
        last_hop = hops.pop(-1)
        hops.append((last_hop[0] + f"\n{target_ip}", last_hop[1]))# Adds the IP address to indicate that it reached max
        print(f"    │ {RED}Max hops ({max_hops}) reached - destination may be further{RESET}")
    
    return hops

def probe_hop_icmp(target_ip: str,
                   ttl: int,
                   timeout: int,
                   port: int = 80,
                   attempts: int = 3) -> dict[str, str]:
    """Probe a single hop using ICMP, attempting 3 times
    
    Args:
        target_ip (str): Destination IP
        ttl (int): Time-to-live value for this hop
        timeout (int): Timeout for probe
        port (int): Target TCP port
        attempts (int): Number of attempts per hop (default 3)
        
    Returns:
        (dict[str, str]): Contains 'ip', 'ip_display', 'avg_rtt', 'responses'
    """
    responses = []
    rtt_times = []
    responding_ip = None
    
    for attempt in range(attempts):
        #create ICMP Echo Request with specific TTL
        packet = IP(dst=target_ip, ttl=ttl) / ICMP()
        
        #send packet and wait for response
        start_time = time.time()
        reply = sr1(packet, timeout=timeout, verbose=0)
        end_time = time.time()
        
        if reply is not None:
            rtt = (end_time - start_time) * 1000  #milliseconds probably better
            rtt_times.append(rtt)
            
            #get the response IP only if we got ICMP response
            if reply.haslayer(ICMP):
                if responding_ip is None:
                    responding_ip = reply.src
                responses.append(True)
            else:
                responses.append(False)
        else:
            responses.append(False)
    
    #calc results
    successful_probes = sum(responses)
    
    if successful_probes == 0:
        #all packets dropped
        return {
            'ip': None,
            'ip_display': '* * *',
            'avg_rtt': -1,
            'responses': responses
        }
    else:
        avg_rtt = sum(rtt_times) / len(rtt_times)
        return {
            'ip': responding_ip,
            'ip_display': responding_ip,
            'avg_rtt': avg_rtt,
            'responses': responses
        }

def probe_hop_tcp(target_ip: str,
                  ttl: int,
                  timeout: int,
                  port: int = 80,
                  attempts: int = 3) -> dict[str, str]:
    """Probe a single hop using TCP SYN, attempting 3 times
    
    Args:
        target_ip (str): Destination IP
        ttl (int): Time-to-live value for this hop
        timeout (int): Timeout for probe
        port (int): Target TCP port
        attempts (int = 3): Number of attempts per hop (default 3)
        
    Returns:
        (dict[str, Any]): Contains 'ip', 'ip_display', 'avg_rtt', 'responses'
    """
    responses = []
    rtt_times = []
    responding_ip = None
    
    for attempt in range(attempts):
        sport = random.randint(1024,65535)
        #create TCP SYN packet with specific TTL
        packet = IP(dst=target_ip, ttl=ttl) / TCP(dport=port, sport=sport, flags="S")
        
        #send packet and wait for response
        start_time = time.time()
        reply = sr1(packet, timeout=timeout, verbose=0)
        end_time = time.time()
        
        if reply is not None:
            rtt = (end_time - start_time) * 1000  #milliseconds
            rtt_times.append(rtt)
            
            #get the response IP only if we get ICMP time exceeded or
            #TCP response from final destination
            if reply.haslayer(ICMP) or reply.haslayer(TCP):
                if responding_ip is None:
                    responding_ip = reply.src        
                responses.append(True)
            else:
                responses.append(False)
        else:
            responses.append(False)
    
    #calc results
    successful_probes = sum(responses)
    
    if successful_probes == 0:
        #all packets dropped
        return {
            'ip': None,
            'ip_display': '* * *',
            'avg_rtt': -1,
            'responses': responses
        }
    else:
        avg_rtt = sum(rtt_times) / len(rtt_times)
        return {
            'ip': responding_ip,
            'ip_display': responding_ip,
            'avg_rtt': avg_rtt,
            'responses': responses
        }
