"""Prints the OS information from the OS scan
"""

from custobj.Address_Info import Address_Info

def os_report(do_traceroute: bool,
             portscan: str,
             target_info: Address_Info,
             colors: dict[str, str]) -> None:
    """Displays OS information given in the target_info object

    Args:
        do_traceroute (bool): Changes what gets output
        portscan (str): The value passed into the main function containing the ports to scan
        target_info (Address_Info): The object containing the OS info of it's IP address
        colors (dict[str, str]): The dictionary of colors for display purposes
    """
    print(f" │")
    prefix = ' ├─' if do_traceroute or portscan is not None else ' ╰─'
    print(f" │ ╭──────────────────╮")
    print(f"{prefix}┤ {colors['BOLD']}Operating System{colors['RESET']} │")
    prefix = ' │ ' if do_traceroute or portscan is not None else '   '
    print(f"{prefix}╰┬─────────────────╯")
    
    os, conf = target_info.get_os_info()
    
    #set color
    if conf < 50:
        color = colors['RED']
    elif conf < 80:
        color = colors['YELLOW']
    else:
        color = colors['GREEN']
    
    if os is None: os = "Unknown"
    print(f"{prefix} ├─[System: {os}]")
    print(f"{prefix} ╰─[Confidence: {color}{conf}%{colors['RESET']}]")