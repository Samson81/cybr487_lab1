"""The module for displaying the selfscan
"""

def selfscan_report(listening_ports: list[dict]) -> None:
    """Generate a formatted report of listening ports

    Args:
        listening_ports (list[dict]): The ports that are currently being listened on
    """
    if not listening_ports:
        return "No listening ports found.\n"
    
    #sort by port number
    listening_ports.sort(key=lambda x: x['port'])

    #build header box
    header_text = f"Self Scan Report"
    header_width = len(header_text) + 4

    print(f"\n┌{'─' * (header_width - 2)}┐")
    print(f"│ {header_text} │")
    print(f"└┬{'─' * (header_width - 3)}┘")
    print(f" │")
    
    #build content box
    lines = [f"{'PORT':<8} {'PROTOCOL':<10} {'ADDRESS':<18} {'PID':<8} {'PROCESS'}"]
    for port in listening_ports:
        pid_str = str(port['pid']) if port['pid'] else "N/A"
        process_str = port['process'] if port['process'] else "N/A"

        line = f"{port['port']:<8} {port['protocol']:<10} {port['address']:<18} {pid_str:<8} {process_str}"
        lines.append(line)

    #find the longest line
    content_width = max(len(line) for line in lines)

    print(f" │ ┌{'─' * content_width}──┐")

    #print column headers and separator
    header = lines.pop(0)
    print_boxed_line(header, content_width, " │ │ ")
    print(f" └─┤{'-' * content_width}--│")

    #print each line
    for line in lines:
        print_boxed_line(line, content_width)
    
    print(f"   │{'-' * content_width}--│")
    
    total = f"Total listening ports: {len(listening_ports)}"
    print_boxed_line(total, content_width)

    print(f"   └{'─' * content_width}──┘\n")
    
def print_boxed_line(text: str, width: int, start: str = "   │ ") -> None:
    """Print text in a box with padding to match width
    
    Args:
        text (str): The text to surround
        width (int): The max width for the data
        start (str = "   | "): The start of the box
    """
    padding = max(0, width - len(text))
    print(f"{start}{text}{' ' * padding} │")