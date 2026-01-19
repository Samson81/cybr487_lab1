"""Port scanning functionality
"""

def scan_ports(ip: str, timeout: int = 2) -> dict[int, str]:
    """Scan common ports on a target IP
    
    Args:
        ip: Target IP address to scan
        timeout: Timeout in seconds for each port check
        
    Returns:
        dict: Dictionary mapping port numbers to service names
    """
    #placeholder that just returns fake results for now
    return {
        22: "ssh",
        80: "http",
        443: "https"
    }
