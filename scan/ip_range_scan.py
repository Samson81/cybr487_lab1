"""Scan class

Provides:
 - the default Scan class
 - a simple interface for all scan types
 - scan() method
"""

import pkgutil
import importlib
import scan.plugins as scans
import ipaddress

class Scan:
    def __init__(self,
                 ip_range: str | list[str],
                 timeout : int = 2,
                 scan_type : str = "arp") -> None:
        """Initialization of the Scan class

        :param self:
        :param ip_range: An IP range in CIDR notation (e.g 192.168.1.0/24)
        :type ip_range: str
        :param timeout: The max time in seconds to wait for a packet
        :type timeout: int
        :param scan_type: What type packet to use in the scan
        :type scan_type: str
        """
        self._ip_range = ip_range
        self._timeout = timeout
        self._scan_type = scan_type
        self._seen_ips = []

        self._plugins = self._load_plugins()

    def _load_plugins(self):
        plugins = {}

        for plugin in pkgutil.iter_modules(scans.__path__):
            module = importlib.import_module(f"{scans.__name__}.{plugin.name}")

            scan_name = getattr(module, "SCAN_TYPE", "")
            scan_function = getattr(module, "scan", "")

            if scan_name != "" and callable(scan_function):
                plugins[scan_name] = scan_function
            else:
                print(f"Invalid Plugin Loaded: {plugin.name}\nSkipping!!!")

        return plugins


    def scan(self) -> list[str]:
        """Calls the chosen scan types scan function with
        """
        scan_function = self._plugins.get(self._scan_type)

        if not scan_function:
            print(f"Undefined Scan Type {self._scan_type}\n Using ARP.")
            scan_function = self._plugins.get(self._scan_type)

        self._seen_ips = scan_function(self._ip_range, self._timeout)

        temp_list = sorted(self._seen_ips, key=ipaddress.IPv4Address)

        return temp_list