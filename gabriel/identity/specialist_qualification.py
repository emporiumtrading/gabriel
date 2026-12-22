"""Per-agent exact-configuration qualification; engineering fixtures cannot admit a model."""
from gabriel.identity.model_routes import RouteError
from gabriel.identity.model_evaluation import digest,evaluate
from gabriel.identity.service import InvalidIdentityInput
from gabriel.identity.specialist_agents import ROLES,VERSION,configuration


def _runtime(role,model,provider):
    if type(model) is not str or type(provider) is not str:
        raise InvalidIdentityInput('invalid_agent_qualification_route')
    try:
        return configuration(role,model,provider)
    except RouteError as exc:
        raise InvalidIdentityInput('invalid_agent_qualification_route') from exc


def evaluation_configuration(role,model,provider='openrouter'):
    return _evaluation(_runtime(role,model,provider))


def _evaluation(current):
    return dict(provider=current['provider'],model=current['model'],endpoint_policy=current['route_registry_version'],
        prompt_sha256=current['prompt_digest'],adapter_version='agent/'+digest(current),
        redaction_version=current['projection_version'],compression_version='none-v1',parameters=current['parameters'])


def evaluate_agents(submissions):
    if type(submissions) is not dict or set(submissions)!=set(ROLES):
        raise InvalidIdentityInput('all_registered_agent_qualifications_required')
    reports={};generations=set()
    for role in ROLES:
        packet=submissions[role]
        required={'model','runtime_configuration_digest','corpus','runs','reviews'}
        if type(packet) is not dict or set(packet) not in (required,required | {'provider'}):
            raise InvalidIdentityInput('invalid_agent_qualification')
        # Legacy submissions are OpenRouter-only. Never infer a route from model name.
        current=_runtime(role,packet['model'],packet.get('provider','openrouter'))
        expected=digest(current)
        if packet['runtime_configuration_digest']!=expected:
            raise InvalidIdentityInput('stale_agent_qualification_configuration')
        runs=packet['runs']
        if (type(runs) is not list or len(runs)>2000
                or any(type(run) is not dict or not isinstance(run.get('generation_id'),str) for run in runs)):
            raise InvalidIdentityInput('invalid_agent_qualification_runs')
        current_generations={run['generation_id'] for run in runs}
        if len(current_generations)!=len(runs) or generations & current_generations:
            raise InvalidIdentityInput('agent_qualification_generation_reused')
        generations.update(current_generations)
        report=evaluate(packet['corpus'],_evaluation(current),packet['runs'],packet['reviews'])
        reports[role]=dict(report,runtime_configuration_digest=expected)
    return dict(version=VERSION,roles=reports,automated_gate='pass' if all(r['automated_gate']=='pass' for r in reports.values()) else 'fail',
        production_admission=False,independent_release_acceptance='pending',
        tool_loop_and_browser_acceptance='requires_separate_workflow_evidence')
