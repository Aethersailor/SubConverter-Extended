function sortNodes(nodes, compare) {
    const order = nodes.map((_, i) => i);
    return order.sort((i, j) => {
        const a = nodes[i], b = nodes[j];
        const result = compare(a, b);
        if (typeof result === "number" && Number.isFinite(result)) return result;
        // Legacy predicates use true for "a precedes b". A false result
        // also covers ties, so check the reverse before moving either node.
        if (typeof result === "boolean") {
            if (result) return -1;
            const reverse = compare(b, a);
            if (typeof reverse === "boolean") return reverse ? 1 : 0;
        }
        throw new TypeError("compare must return a boolean or a finite number");
    });
}
