"""The class for custom IP tracking data

Tracks:
- The IP address
- The hops from that IP address
- The open ports
- The closed ports
"""

class Address_Info:
    """A Class for tracking information about an IP address

    - Hops from this IP
    - Open ports
    - Closed ports
    """
    def __init__(self, ipaddr: str) -> None:
        """Creates a new Address_Info with the given IP, and initializes the object

        Args:
            ipaddr (str): The IP address for this object
        """
        if not ipaddr:
            self._ip = '0.0.0.0'
        else:
            self._ip = ipaddr 

        self.hops = {} # Hops from this IP {hop_ip: rtt}
        self.oports = [] # Open scanned ports
        self.cports = [] # Open closed ports
        self.services = {} # The services running on each port {port: service} Use as alternative to oports

    def __str__(self):
        return f"{self.ip()}:\nTraceroute Hops: {self.hops}\nOpen Ports: {self.oports}\nClosed Ports:p {self.cports}"

    def ip(self) -> str:
        """Returns the IP address that was passed in before.
        
        Use instead of the internal variable to prevent writing to it, the passed in 
        IP should be considered final.

        Return:
            str: The IP address that was passed in
        """
        return self._ip
    
    def scanned_port(self, port: int, open: bool):
        """Appends to a list whether the scanned port was open or closed.

        Args:
            port (int): The port to append
            open (bool): Whether the port was open or closed
        """
        if open:
            self.oports.append(port)
        else:
            self.cports.append(port)
