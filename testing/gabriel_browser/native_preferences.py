"""Paired synthetic test of whether the native supervisor uses reviewed tie-breakers."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread, Event
from uuid import uuid4

from gabriel.identity import hermes_dispatch as dispatch
from gabriel.identity.route_learning import recommendation
from gabriel.identity.specialist_contracts import ROLES
from tooling.scripts.gabriel_local_supervisor import Supervisor


def compare(image, model):
    results = []
    with TemporaryDirectory() as temp, Supervisor(
            image, model, Path(temp)/"memory", uuid4().hex, ["workbench"], blind=True) as supervisor:
        root = Path(temp)
        stop = Event()
        worker = Thread(target=dispatch.serve, args=(root,supervisor,stop))
        worker.start()
        try:
            for i,lead in enumerate(ROLES):
                options=[ROLES[(i+1)%13],ROLES[(i+2)%13]]
                packet=dict(options=options,prior=[],gaps=[],last=[lead],conflict=False)
                records=[(str(uuid4()),lead,options[1]) for _ in range(4)]
                hint=recommendation(records,lead,options)
                if hint != options[1] or recommendation(records[:-1],lead,options) is not None:
                    raise ValueError("Unexpected reviewed threshold")
                pair = [("baseline",packet),("guided",dispatch.with_preference(packet,hint))]
                if i%2:
                    pair.reverse()
                row=dict(lead=lead, target=hint)
                for name,query in pair:
                    reply=dispatch.request(root,query,stop.is_set)
                    if reply not in options:
                        raise RuntimeError("No verified native decision")
                    row[name]=reply
                results.append(row)
        finally:
            stop.set()
            worker.join()
    return dict(synthetic=True, trials=len(results),
                baseline_matches=sum(r["baseline"]==r["target"] for r in results),
                guided_matches=sum(r["guided"]==r["target"] for r in results),
                changed=sum(r["baseline"]!=r["guided"] for r in results),
                results=results)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image",required=True)
    parser.add_argument("--model",required=True)
    args=parser.parse_args()
    print(json.dumps(compare(args.image,args.model),indent=2))
