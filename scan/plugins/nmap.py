"""Function that mimics the default nmap scan
"""

from threads.CustomThread import CustomThread, loading, NOT_DONE
from scan.plugins import tcp, icmp, arp
import time

# The string to put into the program to call this
SCAN_TYPE = "nmap"

def scan(ip: (str | list[str]),
         timeout: int = 2) -> list[str]:
    """A scan that mimics the default nmap scan.

    This scan sends the following packets to each IP address:
    - ARP 
    - ICMP Echo
    - ICMP Timestamp
    - TCP ACK on port 80
    - TCP SYN on port 443

    Args:
        ip (str | list[str]): A string or list that contain the IP addresses to scan
        timeout (int): The time in seconds to wait for a packet. Default 2
    
    Returns:
        list[str]: A list that contains all the IP addresses from the 5 scans
    """
    
    print("**Note**: This scan can take some time")

    t1 = CustomThread(arp.scan, ip=ip, timeout=timeout) # arp
    t2 = CustomThread(icmp.scan, ip=ip, timeout=timeout) # echo
    t3 = CustomThread(icmp.scan, ip=ip, timeout=timeout, flags=13) # timestamp
    t4 = CustomThread(tcp.scan, ip=ip, timeout=timeout, port=80, flags="A") # ack
    t5 = CustomThread(tcp.scan, ip=ip, timeout=timeout, port=443, flags="S") # syn

    # Start threads
    for t in [t1, t2, t3, t4, t5]:
        t.start()
    
    # Join back threads
    for t in [t1, t2, t3, t4, t5]:
        t.join()

    # Joining the outputs
    seen_ips = t1.result + t2.result + t3.result + t4.result + t5.result

    return seen_ips