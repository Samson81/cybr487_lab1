

import pydot
from custobj.Address_Info import Address_Info

def visualizer(network_map: dict[str, Address_Info]):
    if len(network_map) > 20:
        rank = "LR"
    
    else: 
        rank = "TB"

    graph = pydot.Dot("traceroute", graph_type ="graph", bgcolor="white", 
                    splines = "line", rankdir= rank)
    
    node = pydot.Node("root", label="root", shape="circle", fillcolor="lightgreen")
    graph.add_node(node)

    for i, info in enumerate(network_map.items()):
        ip = info[0]
        obj = info[1]
        label = f"{ip}\nPorts {obj.oports}"

        for _ in obj.hops:
            node = pydot.Node(f"info{i}", label=label)

        if i == 0:
            graph.add_edge(pydot.Edge("root:s", f"info{i}", penwidth='2.0'))
        else:
            graph.add_edge(pydot.Edge(f"info{i-1}", f"info{i}", penwidth='2.0'))

    graph.write_png('output.png')
