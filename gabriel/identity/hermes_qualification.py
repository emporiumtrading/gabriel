"""Offline exact-config supervisor qualification; never grants production admission."""
import argparse
import json
import sys

from gabriel.identity.model_routes import RouteError
from gabriel.identity.hermes_supervisor import configuration,DEFAULT_MODEL,VERSION
from gabriel.identity.model_evaluation import EvaluationError,digest,evaluate,load_json
from gabriel.identity.service import InvalidIdentityInput


def _runtime(stage,model,provider):
    if type(model) is not str or model != DEFAULT_MODEL or type(provider) is not str:
        raise InvalidIdentityInput('invalid_hermes_qualification_route')
    try:
        return configuration(stage,model,provider)
    except RouteError as exc:
        raise InvalidIdentityInput('invalid_hermes_qualification_route') from exc


def evaluation_configuration(stage,model=DEFAULT_MODEL,provider='openrouter'):
    return _evaluation(_runtime(stage,model,provider))


def _evaluation(current):
    return dict(provider=current['provider'],model=current['model'],endpoint_policy=current['route_registry_version'],
        prompt_sha256=current['prompt_digest'],adapter_version='hermes/'+current['stage']+'/'+digest(current),
        redaction_version='hermes-typed-facts-v1',compression_version='none-v1',parameters=current['parameters'])


def evaluate_supervisor(submissions):
    if type(submissions) is not dict or set(submissions)!={'plan','report'}:
        raise InvalidIdentityInput('both_hermes_stage_qualifications_required')
    reports={};generations=set()
    for stage in ('plan','report'):
        row=submissions[stage]
        required={'model','runtime_configuration_digest','corpus','runs','reviews','planning_labels'}
        if type(row) is not dict or set(row) not in (required,required | {'provider'}):
            raise InvalidIdentityInput('invalid_hermes_qualification')
        # Legacy submissions are OpenRouter-only. Never infer a route from model name.
        config=_runtime(stage,row['model'],row.get('provider','openrouter'))
        if row['runtime_configuration_digest']!=digest(config):
            raise InvalidIdentityInput('stale_hermes_qualification_configuration')
        labels=row['planning_labels']
        if stage=='plan' and type(labels) is not dict or stage=='report' and labels is not None:
            raise InvalidIdentityInput('invalid_hermes_planning_labels')
        runs=row['runs']
        if (type(runs) is not list or len(runs)>2000
                or any(type(run) is not dict or not isinstance(run.get('generation_id'),str) for run in runs)):
            raise InvalidIdentityInput('invalid_hermes_qualification_runs')
        ids={run['generation_id'] for run in runs}
        if len(ids)!=len(runs) or ids & generations:
            raise InvalidIdentityInput('hermes_qualification_generation_reused')
        generations.update(ids)
        report=evaluate(row['corpus'],_evaluation(config),runs,row['reviews'],_planning_labels=labels)
        reports[stage]=dict(report,runtime_configuration_digest=digest(config),planning_labels_sha256=digest(labels))
    return dict(version=VERSION,stages=reports,automated_gate='pass' if all(r['automated_gate']=='pass' for r in reports.values()) else 'fail',
        production_admission=False,independent_release_acceptance='pending',
        scope='Supervisor decision and assignment quality; separate specialist, tool-loop, console, OS and operational acceptance still required.')


def configuration_snapshot():
    from gabriel.identity import specialist_agents
    return dict(version=VERSION,production_admission=False,network_calls=0,
        supervisor={stage:dict(runtime=configuration(stage),runtime_configuration_digest=digest(configuration(stage)),
            evaluation=evaluation_configuration(stage)) for stage in ('plan','report')},
        specialists={role:dict(runtime=specialist_agents.configuration(role),runtime_configuration_digest=digest(specialist_agents.configuration(role))) for role in specialist_agents.ROLES},
        required_evidence=['Independent family-disjoint sealed corpus and artifact rights',
            'Exact-input live-provider runs with usage/cost provenance',
            'Independent analyst reviews bound to the original model answers',
            'Planning labels bound to held-out input hashes and retained outside model requests',
            'Separate real-console, native OS, recovery, operational and human release acceptance'])


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--submissions')
    choice.add_argument('--configurations',action='store_true')
    args=parser.parse_args(argv)
    try:
        result=configuration_snapshot() if args.configurations else evaluate_supervisor(load_json(args.submissions))
        print(json.dumps(result,sort_keys=True,indent=2))
        return 0 if args.configurations or result['automated_gate']=='pass' else 2
    except (EvaluationError,InvalidIdentityInput,TypeError,KeyError,RecursionError):
        sys.stderr.write('Supervisor qualification rejected invalid or unreadable artifacts.\n')
        return 2


if __name__=='__main__':raise SystemExit(main())
