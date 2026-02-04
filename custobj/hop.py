"""Custom object to hold hop data
"""

class Hop:
    """The Hop object contains both the hop and it's round trip time
    """
    def __init__(self, hop: str, rtt: float):
        """Creates a Hop object containing a hop and it's round trip time

        Args:
            hop (str): The IP address of the hop
            rtt (float): The round trip time for this hop
        """
        self.hop = hop
        self.rtt = rtt