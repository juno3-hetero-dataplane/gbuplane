from collections import defaultdict

def greedy_vertex_cover(edges):
    # Make edge set with sorted tuples
    uncovered_edges = set(tuple(sorted(edge)) for edge in edges)
    cover = set()

    while uncovered_edges:
        # Count degree of each node in uncovered edges
        degree = defaultdict(int)
        for u, v in uncovered_edges:
            degree[u] += 1
            degree[v] += 1

        # Pick the node with the highest degree
        node = max(degree, key=degree.get)
        cover.add(node)

        # Remove all edges covered by this node
        uncovered_edges = {
            (u, v) for (u, v) in uncovered_edges if node not in (u, v)
        }

    return len(cover)



    
pairs = [["A1", "B1"], ["A1", "C1"], ["A1", "D1"],
     ["B1", "B2"], ["C2", "B1"]]

print(greedy_vertex_cover(pairs))  # Output: 2
