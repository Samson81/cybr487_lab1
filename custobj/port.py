"""A custom object to link the service and frequency from nmap-services to a port in a dictionary
"""

class Port:
    """The class that links both the service and frequency of a port
    """
    def __init__(self, service: str, frequency: float) -> None:
        """The class that links both the service and frequency of a port

        Args:
            service (str): The default service of a port
            frequency (float): The frequency of how often the port is used.
        """
        self.service = service
        self.frequency = frequency