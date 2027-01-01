"""Flag semantically close synthetic pairs for review without changing their scores."""
import json
from .blind_series import load, normalized
from .focus_report import DIRECTORY
from .semantic_review import vectors


def neighbors():
    import numpy as np
    ids, rows = [], []
    for n in range(21, 29):
        for writer in ("delta", "oak", "sparrow"):
            name = writer+str(n)
            for i, row in enumerate(load(DIRECTORY/(name+"-pack.json"))):
                ids.append((n, name, i))
                rows.append(row)
    if len({normalized(row) for row in rows}) != len(rows):
        raise ValueError("Repeated observations")
    texts = [t for row in rows for _, t in row["observations"]]
    data = np.concatenate([np.asarray(vectors(texts[i:i+96])) for i in range(0, len(texts), 96)])
    centered = data - data.mean(axis=0)
    unit = centered / np.maximum(np.linalg.norm(centered,axis=1,keepdims=True),1e-10)
    pairs = unit.reshape(len(rows), 2, -1)
    similarity = (pairs[:,0] @ pairs[:,0].T + pairs[:,1] @ pairs[:,1].T)/2
    result = []
    for i,(wave,name,index) in enumerate(ids):
        if wave not in (23,24,27,28):
            continue
        j = int(similarity[i,:i].argmax())
        result.append(dict(case=[name,index], other=ids[j][1:], similarity=round(float(similarity[i,j]),5)))
    return dict(exact_duplicates=0, cases=len(rows), manual_review=sorted(
        result, key=lambda x:x["similarity"], reverse=True)[:12])


if __name__ == "__main__":
    print(json.dumps(neighbors(), indent=2))
