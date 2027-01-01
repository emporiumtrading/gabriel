"""Separate immutable baselines, then apply a test-only overlay to a disposable checkout."""
import hashlib, subprocess, sys, importlib.util
from pathlib import Path
from playwright.sync_api import sync_playwright

if not __debug__:
    raise RuntimeError('Assertions required')
old, new = Path('previous'), Path('candidate')
fixture = 'testing/gabriel_browser/console_layouts.py'
def git(root,*args):
    return subprocess.check_output(['git','-C',str(root),*args]).decode().strip()
def load(root,name):
    path=root/fixture
    m=importlib.util.module_from_spec(importlib.util.spec_from_file_location(name,path))
    exec(compile(path.read_bytes(),str(path),'exec'),m.__dict__)
    return m
def files(root):
    return {line.split('\t',1)[1]:line.split('\t',1)[0] for line in git(root,'ls-tree','-r','HEAD').splitlines()}
def blob(path):
    b=path.read_bytes().replace(b'\r\n',b'\n')
    return hashlib.sha1(b'blob %d\0'%len(b)+b).hexdigest()
assert git(old,'rev-parse','HEAD')=='16454f302b76ce565d81fb7137a5a2274ac54094'
assert git(new,'rev-parse','HEAD')=='aa094e431e576f5df8c6632d29bb04259475508e'
assert git(new,'log','-1','--pretty=%P').split()==['c856351b094647e4354742ed1acdce53005dc8a8','aa802870e27e6d4116d784793028837c2479f5fd']
assert blob(old/fixture)=='b1dda1ffd6aacc3825c39170fa9f13fcb2c73ea0'
assert blob(new/fixture)=='397760c662bc0e9471183f56e46e18c13b8ebfe3'
assert blob(new/'testing/gabriel_browser/activity_smoke.py')=='e6d7f2856b47010d44235409b38f877459d58a33'
a,b=files(old),files(new)
print('TREES',git(old,'rev-parse','HEAD^{tree}'),git(new,'rev-parse','HEAD^{tree}'))
print('PATHS old-only new-only different',len(a.keys()-b.keys()),len(b.keys()-a.keys()),sum(a[p]!=b[p] for p in a.keys() & b.keys()))
previous=load(old,'previous')
try:
    load(new,'original').detector(new)
except ValueError as e:
    assert str(e)=='substring not found'
    print('EXPECTED #210 missing loop')
else:
    raise AssertionError('re-evaluate changed baseline')
runner = sys.argv[1] if len(sys.argv)>1 else None
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=runner,chromium_sandbox=True,args=['--disable-background-networking'])
    print('BROWSER',browser.version)
    def check(module,root,label):
        rows=[]
        result=module.exercise(browser,root,rows)
        assert result==dict(pages=9,changes=45) and len(rows)==54
        print('PASS',label,'9 pages 45 changes 54 surveys')
    check(previous,old,'#223')
    try:
        previous.exercise(browser,new)
    except RuntimeError as e:
        assert str(e)=='unexpected generated navigation candidates'
        print('EXPECTED old harness on new channel drops links')
    else:
        raise AssertionError('re-evaluate old harness')
    path=new/fixture
    path.write_bytes(path.read_bytes().replace(b'\r\n',b'\n'))
    patch=Path('qa/.github/qa/survey.patch').read_bytes().replace(b'\r\n',b'\n')
    subprocess.run(['git','-c','core.autocrlf=false','apply','-'],input=patch,cwd=new,check=True)
    assert blob(path)=='296cf69f1f21e78ed94d54151828823c8b9c20fe'
    assert git(new,'diff','--name-only')==fixture
    module=load(new,'adapted')
    check(module,new,'overlay')
    # An expanded limit must actually fail the new regression.
    original=module.detector
    for cap in (19,21,32):
        module.detector=lambda root: original(root).replace('queue.length<viewLimit',f'queue.length<{cap}')
        try:
            module.exercise(browser,new)
        except RuntimeError as e:
            assert str(e)=='ordinary console view limit or URL filters changed'
        else:
            raise AssertionError('cap change went undetected')
    print('PASS cap 20 rejected 19 21 32')
    browser.close()
sys.path.insert(0,str((new/fixture).resolve().parent))
import activity_smoke
result=activity_smoke.run(Path(runner) if runner else None)
assert result['generated_activity'] and result['consoles']==dict(pages=9,changes=45)
assert [(v['width'],v['cells'],v['trials']) for v in result['activity_load']]==[(390,416,20),(1280,416,20)]
print('PASS activity recovery 390 1280 416 cells 20 trials each')
