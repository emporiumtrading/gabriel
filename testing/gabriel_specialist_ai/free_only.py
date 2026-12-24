"""Free-account evaluation of a sealed E2 cohort. No production admission."""
import argparse
from datetime import datetime, timezone
import fcntl
from getpass import getpass, GetPassWarning
import json
import os
from pathlib import Path
import re
import sys
import time
import warnings

from gabriel.identity import model_routes as routes
from gabriel.identity.model_protocol import ProbeError, decode, money
from gabriel.identity.model_transport import FreeOnlyTransport
from qualification import (MODEL, ROLES, agents, check_seal, ev, evaluate_agents,
                           evaluation_configuration, plan, require, save)

MODE = 'free-only-v1'
# Conservative single-request reservation. Never extrapolate a paid allowance.
LIMITS = {'groq': dict(day_requests=100, day_tokens=200000, minute_tokens=8000),
          'cloudflare': dict(day_neurons=10000)}


def prepare(root, provider, seal_digest):
    require(provider in LIMITS, 'free_provider_required')
    packets, batches, original = plan(root)
    require(original == ev.load_json(root/'manifest.json'), 'changed_source_manifest')
    check_seal(ev.load_json(root/'seal.json'), original, seal_digest)
    manifest = dict(mode=MODE, source_seal=seal_digest, source_manifest=ev.digest(original),
                    provider=provider, host=routes.FREE_HOSTS[provider],
                    model=routes.upstream_model(MODEL,provider), paid_fallback=False,
                    maximum_usd='0', limits=LIMITS[provider], production_admission=False, roles={})
    for role in ROLES:
        cfg = agents.configuration(role, MODEL, provider)
        packets[role].update(provider=provider, runtime_configuration_digest=ev.digest(cfg))
        requests = {}
        for cid, source in batches[role].items():
            # Only the routing envelope changes. Do not reserialize the user observations.
            body = dict(model=manifest['model'],messages=source['messages'],**cfg['parameters'])
            require(len(ev.canonical(body)) <= 7000, 'wire_limit')
            requests[cid] = ev.digest(body)
            batches[role][cid] = body
        manifest['roles'][role] = dict(runtime_sha256=ev.digest(cfg),requests=requests)
    return packets, batches, manifest


def authorize(root, manifest, trusted):
    binding = ev.load_json(root/'authorization.json')
    require(ev.digest(binding)==trusted and binding==dict(
        mode=MODE, provider=manifest['provider'], source_seal=manifest['source_seal'],
        manifest_sha256=ev.digest(manifest), minimized_evidence_approved=True,
        dedicated_free_account_required=True, paid_fallback=False), 'free_authorization_required')
    require(ev.load_json(root/'manifest.json')==manifest, 'manifest_changed')


def units(provider, inputs, outputs):
    if provider=='groq':
        return inputs+outputs
    require(provider=='cloudflare','free_provider_required')
    return (31818*inputs + 68182*outputs + 999999)//1000000


def case_usage(folder):
    # Case reviews consume free quota but must never be scored as exercises.
    return [ev.load_json(p) for p in (folder/'.case-usage').glob('*.json')]


def capacity(provider, history, now):
    require(provider in LIMITS,'free_provider_required')
    day=[r for r in history if now-r['time']<86400]
    used=sum(r['units'] for r in day)
    if provider=='cloudflare':
        return 0 if used+units(provider,8000,768)<=LIMITS[provider]['day_neurons'] else None
    caps=LIMITS[provider]
    if len(day)>=caps['day_requests'] or used+caps['minute_tokens']>caps['day_tokens']:
        return None
    # One request per rolling minute even if a provider's usage data lags.
    if not day:
        return 0
    return max(0, 61-(now-max(r['time'] for r in day)))


def parse_reply(provider, role, item, response, elapsed):
    require(response['model']==routes.upstream_model(MODEL,provider), 'wrong_model')
    require(len(response['choices'])==1, 'wrong_choice_count')
    choice=response['choices'][0]
    msg=choice['message']
    require(choice['finish_reason']=='stop' and not msg.get('tool_calls')
            and not msg.get('function_call') and type(msg['content']) is str, 'invalid_completion')
    usage=response['usage']
    for obj in (response,usage):
        for key in ('cost','estimated_cost','cost_usd','total_cost','billed_cost'):
            if key in obj:
                require(money(obj[key])==0,'nonzero_billing')
    incoming,outgoing=usage['prompt_tokens'],usage['completion_tokens']
    require(type(incoming) is int and type(outgoing) is int and 0<incoming<=8000 and 0<outgoing<=768,
            'token_bounds')
    require(usage.get('total_tokens',incoming+outgoing)==incoming+outgoing,'usage_mismatch')
    if provider=='groq':
        require(incoming+outgoing<=8000, 'minute_limit')
    result=dict(case_id=item['case_id'], input_sha256=item['input_sha256'],
                configuration_sha256=ev.digest(evaluation_configuration(role,MODEL,provider)),
                origin='live_provider', generation_id=response['id'], latency_ms=elapsed,
                cost_usd=0, input_tokens=incoming, output_tokens=outgoing,
                decision=decode(msg['content']))
    ev.validate_run(result,item)
    require(not result['decision']['requested_actions'], 'tool_request_requires_review')
    return result


def execute(root, client, packets, batches, manifest, *, score=False, clock=time.time,
            pause=time.sleep, progress=print, before_send=None):
    provider=manifest['provider']
    require(provider in LIMITS and manifest['mode']==MODE and manifest['paid_fallback'] is False
            and manifest['maximum_usd']=='0', 'free_only_required')
    if not score:
        require(client.provider==provider,'client_provider_mismatch')
    binding=ev.digest(manifest)
    history=case_usage(root); generations=set()
    for role in ROLES:
        packet=packets[role]
        folder=root/role
        if not score:
            folder.mkdir(exist_ok=True,mode=0o700)
        runs=[]
        for idx,item in enumerate(ev.packets(packet['corpus'],'held_out')):
            body=batches[role][item['case_id']]
            key=ev.digest(body)
            require(key==manifest['roles'][role]['requests'][item['case_id']], 'unapproved_request')
            reservation=folder/f'{idx:02}.reserved'
            receipt=folder/f'{idx:02}.json'
            if receipt.exists():
                held=ev.load_json(reservation)
                record=ev.load_json(receipt)
                require(held==dict(body=key,manifest=binding) and record['reservation']==ev.digest(held),
                        'receipt_binding_changed')
                run=parse_reply(provider,role,item,record['reply'],record['elapsed_ms'])
                require(ev.digest(run)==record['run_sha256'],'run_changed')
            else:
                require(not score, 'missing_live_results')
                require(not reservation.exists(), 'unresolved_reservation_no_retry')
                delay=capacity(provider,history,clock())
                if delay is None:
                    progress('Local daily allowance reached. Resume after the rolling 24-hour limit resets.')
                    return False
                if delay:
                    progress(f'Waiting {int(delay)+1}s for the free quota.')
                    pause(delay)
                if before_send:
                    before_send()
                held=dict(body=key,manifest=binding)
                save(reservation,held)
                start=time.monotonic()
                try:
                    reply=client.send(body)
                except ProbeError as error:
                    # A definite pre-dispatch refusal is safe to retry only on a later manual run.
                    if str(error) in ('provider_http_401','provider_http_403','provider_http_429'):
                        reservation.rename(folder/f'{idx:02}.{time.time_ns()}.refused')
                    raise
                elapsed=int((time.monotonic()-start)*1000)
                run=parse_reply(provider,role,item,reply,elapsed)
                # Preserve the submitted answer, not unrequested auxiliary reasoning.
                clean=dict(id=reply['id'],model=reply['model'],usage=reply['usage'],
                           choices=[dict(finish_reason='stop',message=dict(content=reply['choices'][0]['message']['content']))])
                record=dict(reservation=ev.digest(held),time=clock(),elapsed_ms=elapsed,
                            reply=clean,response_sha256=ev.digest(reply),run_sha256=ev.digest(run),
                            billing='operator_confirmed_free_plan_pending_reconciliation')
                save(receipt,record)
                progress(f'{role} • {idx+1}/20 saved')
            require(run['generation_id'] not in generations,'duplicate_generation')
            generations.add(run['generation_id'])
            runs.append(run)
            history.append(dict(time=record['time'],units=units(provider,run['input_tokens'],run['output_tokens'])))
        if score:
            packet.update(runs=runs,reviews=ev.load_json(folder/'reviews.json'))
        elif not (folder/'worksheet.json').exists():
            save(folder/'worksheet.json',ev.review_template(packet['corpus'],
                evaluation_configuration(role,MODEL,provider),runs)['reviews'])
    if score:
        ledger=ev.load_json(root/'billing.json')
        require(set(ledger)==generations and all(money(v)==0 for v in ledger.values()),
                'free_account_billing_not_reconciled')
        report=evaluate_agents(packets)
        report.update(provider=provider, mode=MODE, ledger_sha256=ev.digest(ledger),
                      billing='operator_supplied_zero_cost_ledger')
        save(root/'report.json',report)
        return report['automated_gate']=='pass'
    return True


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['plan','verify','live','score'])
    parser.add_argument('provider',choices=sorted(LIMITS))
    parser.add_argument('--source',type=Path,default=Path('/source'))
    parser.add_argument('--output',type=Path,default=Path('/results'))
    parser.add_argument('--seal',required=True)
    parser.add_argument('--approval')
    args=parser.parse_args()
    provider=args.provider
    root=args.output
    packets,batches,manifest=prepare(args.source,provider,args.seal)
    if args.action=='plan':
        save(root/'manifest.json',manifest)
        print(ev.digest(manifest))
        return True
    authorize(root,manifest,args.approval)
    if args.action=='verify':
        print(f'{provider}: 13 specialists, 260 sealed requests, no paid fallback.')
        return True
    with (root/'.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if args.action=='score':
            return execute(root,None,packets,batches,manifest,score=True)
        require(sys.stdin.isatty() and os.environ.get('GABRIEL_FREE_PROVIDER')==provider,
                'private_terminal_required')
        warnings.simplefilter('error',GetPassWarning)
        print('Free AI Only. This API does not independently certify your billing tier.')
        print('Use only a dedicated free account with billing disabled. A paid key could incur charges.')
        print('This sends minimized evidence to the selected provider. Ctrl-C pauses the run.')
        if input(f'Confirm the free plan and start by typing {provider.upper()} FREE: ')!=provider.upper()+' FREE':
            print('Cancelled before key entry.')
            return False
        account=''
        if provider=='cloudflare':
            account=input('Cloudflare account ID: ').strip()
            require(re.fullmatch('[a-f0-9]{32}',account),'invalid_account')
        class Credential:
            def reveal(self):
                return getpass('Groq API key: ' if provider=='groq' else 'Cloudflare Workers AI token: ')
        client=FreeOnlyTransport(provider,Credential(),confirmed_plan=provider+':free',account=account)
        return execute(root,client,packets,batches,manifest)


if __name__=='__main__':
    try:
        sys.exit(0 if main() else 2)
    except KeyboardInterrupt:
        sys.exit('Paused. In-flight requests require reconciliation.')
    except Exception as exc:
        code=str(exc) if isinstance(exc,(ev.EvaluationError,ProbeError)) else ''
        safe=code if re.fullmatch('[a-z0-9_]{1,80}',code) else 'check_inputs_and_reservations'
        sys.exit('Stopped without fallback: '+safe)
