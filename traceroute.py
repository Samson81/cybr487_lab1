"""Traceroute functionality
"""

def traceroute(ip: str, trace_type: str, timeout: int = 2) -> list[str]:
    """Perform traceroute to target IP
    
    Args:
        ip: Target IP address
        trace_type: Type of traceroute (icmp or tcp)
        timeout: Timeout in seconds for each hop
        
    Returns:
        list: List of hop information strings
    """
    # Placeholder that just returns fake hops for now
    return [
        "192.168.1.1 (2.3 ms)",
        "10.0.0.1 (5.7 ms)",
        "172.16.0.1 (12.4 ms)",
        f"{ip} (18.9 ms)"
    ]
