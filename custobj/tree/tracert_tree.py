"""
Docstring for custobj.tracert_tree
"""

from custobj.Address_Info import Address_Info
from custobj.tree.node import Node
from socket import gethostbyname_ex, gethostname
from custobj.hop import Hop

class Tree:
    def __init__(self, network_map: dict[str, Address_Info]):
        host_data = gethostbyname_ex(gethostname()) # The IP address of your machine
        if(len(host_data[2]) == 2):
            local_ip = host_data[1]
        else:
            local_ip = '127.0.0.1'
        self.root = Node(local_ip, 0)

        hop_list = self._parse_addr_info(network_map)

        for traceroute in hop_list:
            self.root.add_path(traceroute)
        

    def _parse_addr_info(self, network_map: dict[str, Address_Info]) -> list[list[Hop]]:
        hop_list = []
        for key in network_map.keys():
            info = network_map[key]
            hop_list.append(info.hops())
        return hop_list
