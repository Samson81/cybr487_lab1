"""Displays the Host's IP address
"""

def print_host(idx: int, target_ip: str, colors: dict[str, str]) -> None:
    """Prints the host IP address in a box
    """
    host_text = f"{idx:02d} │ Host: {target_ip}"
    box_width = len(host_text) + 4
    host_text = f"{colors['BOLD']}{idx:02d} │ Host: {target_ip}{colors['RESET']}"

    print(f"\n╭{'─' * (box_width - 2)}╮")
    print(f"│ {host_text} │")
    print(f"╰┬{'─' * (box_width - 3)}╯")