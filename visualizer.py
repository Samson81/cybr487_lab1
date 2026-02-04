

import pydot
from custobj.Address_Info import Address_Info
from custobj.tree.tracert_tree import Tree
from custobj.tree.node import Node


def visualizer(network_map: dict[str, Address_Info]):
    
    
    tree = Tree(network_map)
    
    queue = []
    queue.append(tree.root)
    root_node = pydot.Node(f"{tree.root.ip}{tree.root.depth}", label=tree.root.ip, shape="circle", style="filled", fillcolor="lightblue")

    graph = pydot.Dot(graph_type ="graph", bgcolor="white", layout="twopi")
    graph.set_overlap("false")
    graph.set_splines("true")
    graph.set_ranksep("2")
    graph.set_nodesep("1")

    
    graph.add_node(root_node)
    
    while len(queue) > 0:
        tree_node = queue.pop(0)
        for hop in tree_node.hops.keys():
            tree_hop = tree_node.hops[hop]
            pnode = pydot.Node(f"{tree_hop.ip}{tree_hop.depth}", label=tree_hop.ip, shape="circle", style="filled", fillcolor="lightblue", rank=str(tree_hop.depth))
            graph.add_node(pnode)
            if tree_hop.rtt == -1 or isinstance(tree_hop.rtt, str):
                rtt = ""
            else:
                rtt = f"{float(tree_hop.rtt):.2f} ms"
            
            graph.add_edge(pydot.Edge(f"{tree_node.ip}{tree_node.depth}", f"{tree_hop.ip}{tree_hop.depth}", penwidth='2.0', label=rtt, labeldistance="2.5", labelangle="25",))
            queue.append(tree_hop)

    graph.write_pdf('visualization.pdf')