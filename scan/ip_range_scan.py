'''
Scan class

Provides:
 - the default Scan class
 - a simple interface for all scan types
 - scan() method
'''

from scapy.all import *
import scan.scans as scans

class Scan:
    def __init__(self, ip_range: str,
                  timeout : int = 2, 
                  scan_type : str = "arp") -> None:
        '''
        Initialization of the Scan class
        
        :param self:
        :param ip_range: An IP range in CIDR notation (e.g 192.168.1.0/24)
        :type ip_range: str
        :param timeout: The max time in seconds to wait for a packet
        :type timeout: int
        :param scan_type: What type packet to use in the scan
        :type scan_type: str
        '''
        self._ip_range = ip_range
        self._timeout = timeout
        self._scan_type = scan_type
        self._seen_ips = []

    def scan(self) -> list[str]:
        match self._scan_type.lower():
            case "arp":
                self._seen_ips = scans.scan_arp(self._ip_range, self._timeout)
            case _:
                print(f"Undefined Scan Type: {self._scan_type}\nUsing ARP")
                self._seen_ips = scans.scan_arp(self._ip_range, self._timeout)

        return self._seen_ips