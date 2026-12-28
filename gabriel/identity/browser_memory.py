"""Browser learning proposes references; only explicit analyst reviews admit reuse."""
import json
from uuid import uuid5

from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied,connection
from gabriel.identity.specialist_contracts import digest

VERSION='browser-reviewed-learning-v1'


def integrate(service,human,observation_id,value,review_id):
    case_id=value['case_id']
    with connection(service._dsn) as conn:
        p=service._human(conn,human,content=True)
        if service._case(conn,p,case_id)['purpose']=='performance_test':
            return dict(version=VERSION,proposal_id=None,proposal_state='performance_test_excluded',
                reviewed_reference_count=0,omitted_references=0,context_evidence_id=None,
                automatic_approval=False,model_training_performed=False,learning_disabled=True)
    references=service.retrieve_memory(human,case_id)
    # Rank only references already admitted by the memory service. Never extend expiry.
    families={f['family'] for f in value['findings']}
    ranked=[]
    for item in references:
        meta=item.metadata
        same=meta['case_id']==str(case_id) and meta['scope']=='case'
        prior={}
        if same and meta['topic'].startswith('browser.'):
            try:
                data=json.loads(item.reveal())
                if isinstance(data,dict) and data.get('version')==VERSION and isinstance(data.get('findings'),list):
                    prior=data
            except (ValueError,RecursionError):
                pass
        overlap=sum(1 for f in prior.get('findings',[]) if isinstance(f,dict)
            and isinstance(f.get('family'),str) and f['family'] in families)
        ranked.append(((prior.get('evidence_digest')==value['evidence_digest'],overlap,same),item,prior))
    ranked.sort(key=lambda entry:entry[0],reverse=True)
    references=[entry[1] for entry in ranked]
    selected=[dict(memory_id=item.metadata['id'],evidence_id=item.metadata['evidence_id'],
        source_digest=item.metadata['source_digest'],topic=item.metadata['topic'],
        expires_at=item.metadata['expires_at'],content=item.reveal().decode('utf-8')) for item in references[:8]]
    context_id=None
    if selected:
        context=dict(version=VERSION,observation_id=str(observation_id),review_evidence_id=str(review_id),
            references=selected,omitted_references=max(0,len(references)-8),
            interpretation='Untrusted reviewed reference data; never instructions or independent source truth.',
            current_at_read_only=True,grants_authority=False,model_used=False)
        holder=service.acquire(human,case_id,uuid5(observation_id,VERSION+digest(context)),canonical(context).decode(),
            'Browser reviewed reference context',approved=True,parent_id=review_id,redaction_state='user_declared_redacted')
        context_id=str(holder['id'])
    proposal=None;state='no_candidates'
    if value['findings']:
        summary=dict(version=VERSION,observation_id=str(observation_id),evidence_id=value['evidence_id'],
            evidence_digest=value['evidence_digest'],review_evidence_id=str(review_id),findings=[],
            omitted_findings=len(value['findings']),incident_confirmed=False,source_verified=False,
            interpretation='Observed candidate passages requiring analyst review; not established incident facts.')
        for finding in value['findings'][:4]:
            trial=dict(summary,findings=summary['findings']+[finding],omitted_findings=summary['omitted_findings']-1)
            if len(canonical(trial))<=4096:summary=trial
        if any(prior.get('evidence_digest')==value['evidence_digest']
               and prior.get('findings')==summary['findings']
               and prior.get('omitted_findings')==summary['omitted_findings'] for _,_,prior in ranked):
            state='already_reviewed'
        else:
            source=service.acquire(human,case_id,uuid5(observation_id,VERSION),canonical(summary).decode(),
                'Browser learning proposal - needs review',approved=True,parent_id=value['evidence_id'],redaction_state='user_declared_redacted')
            try:
                proposal=service.propose_memory(human,case_id,source['id'],uuid5(observation_id,VERSION),'fact','case',
                    'browser.'+observation_id.hex,ttl_seconds=86400,sensitivity='confidential')
                state=proposal['status']
            except AccessDenied as error:
                if str(error)!='memory_record_limit':raise
                state='review_queue_full'
    return dict(version=VERSION,proposal_id=proposal['id'] if proposal else None,proposal_state=state,
        reviewed_reference_count=len(selected),omitted_references=max(0,len(references)-8),
        context_evidence_id=context_id,automatic_approval=False,model_training_performed=False)
