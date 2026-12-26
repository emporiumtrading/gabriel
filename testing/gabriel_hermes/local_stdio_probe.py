"""Offline generated protocol regression on an exact local Hermes image."""
import json
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

# Actual Hermes process from the scanned image; generated choices only.
# No provider route, network, fallback, credentials, or native device claim.
image=subprocess.check_output(['docker','image','inspect','-f','{{.Id}}',sys.argv[1]],text=True).strip()
assert image.startswith('sha256:') and len(image)==71
source=Path('gabriel/hermes/local_supervisor.py').resolve()
revision='bf0203a794a07aac3ff764972ab9087baa4e4f4e'
def exercise(frames):
    name='gabriel-generated-stdio-'+uuid4().hex
    command=['docker','run','--rm','--name',name,'--pull=never','-i',
             '--network','none','--read-only','--tmpfs','/tmp:rw,nosuid,nodev,size=128m',
             '--cap-drop','ALL','--security-opt','no-new-privileges','--memory=1g','--cpus=2',
             '--mount',f'type=bind,source={source},target=/supervisor.py,readonly',
             '--entrypoint','/opt/hermes/.venv/bin/python',image,'-B','/supervisor.py']
    try:
        result=subprocess.run(command,input=''.join(json.dumps(x)+'\n' for x in frames),
                              text=True,capture_output=True,timeout=240)
    except subprocess.TimeoutExpired:
        # Stop only this generated test container; no existing installation or volume.
        subprocess.run(['docker','stop','-t','3',name],stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL,timeout=15,check=False)
        raise
    lines=[json.loads(line) for line in result.stdout.splitlines()]
    return result.returncode,lines
prompt1='Generated read-only priority. Options: 0: review events; 1: review alerts.'
prompt2='Generated second priority. Options: 0: review overview.'
rc,frames=exercise([dict(prompt=prompt1,count=2),dict(index=1),
                    dict(prompt=prompt2,count=1),dict(index=0),dict(close=True)])
assert rc==0, ('bridge_exit',rc,[list(x) for x in frames])
assert frames==[dict(ready=revision),dict(inference=prompt1),dict(decision=1),
                dict(inference=prompt2),dict(decision=0)], [list(x) for x in frames]
rc,frames=exercise([dict(prompt=prompt1,count=2),dict(index=2),dict(close=True)])
assert rc!=0 and frames[:2]==[dict(ready=revision),dict(inference=prompt1)]
assert sum('error' in x for x in frames)==1 and not any('decision' in x for x in frames)
print(json.dumps(dict(scanned_image=image,hermes_revision=revision,generated_bound_exchanges=2,
                      invalid_index_denied=True,provider_requests=0,native_model_qualified=False)))
