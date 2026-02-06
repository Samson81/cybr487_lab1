"""Displays the traceroute
"""

from custobj.Address_Info import Address_Info
from scans.traceroute_scan.traceroute import traceroute
from argparse import Namespace

def traceroute_report(args: Namespace,
                     target_info: Address_Info,
                     colors: dict[str, str]) -> None:
    """Prints the traceroute for the passed in object

    Args:
        args (Namespace): The arguments passed into main
        target_info (Address_Info): The object containing the IP address to perform the traceroute on
        colors (dict[str, str]): The dictionary of colors for display purposes
    """
    tr_name = f"Traceroute - {args.traceroute.upper()}"
    box_width = len(tr_name)
    
    print(f" │")            
    print(f" │ ╭─{'─' * (box_width)}─╮")
    print(f" ╰─┤ {colors['BOLD']}{tr_name}{colors['RESET']} │")
    print(f"   ╰─┬{'─' * (box_width)}╯")
    print(f"    ╭┴─╮")           
        
    traceroute(target_info, args)
    
    print(f"    ╰──╯")