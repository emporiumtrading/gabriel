"""Versioned, read-only local hunt playbooks over supplied case event snapshots."""

REGISTRY_VERSION='gabriel-local-hunt-playbooks-v1'
MAX_EVENTS=256
MAX_SOURCE_EVIDENCE=32

# These plans operate only on typed events already supplied as evidence in the
# selected case. They never run a console query, navigate a page, call a model,
# or issue a response action.
PLAYBOOKS={
    'all-local-patterns':{
        'version':'1.1.0',
        'title':'All local event patterns',
        'description':'Review all supported bounded event patterns in this case snapshot.',
        'required_sources':('authentication','process','network','file','kernel','boot'),
        'rule_ids':(
            'repeated-account-failures-10-in-300s',
            'multi-account-failures-10-accounts-5-in-300s',
            'reported-unauthorized-authentication',
            'success-after-repeated-failures',
            'authenticated-remote-execution-chain-in-300s',
            'same-process-multisource-spread-in-300s',
            'bulk-file-change-with-ransom-or-backup-indicator',
            'reported-kernel-or-boot-integrity-violation',
            'authorized-assessment-sequence-300s',
            'novel-process-exploit-like-chain-300s',
        ),
    },
    'authentication-risk':{
        'version':'1.1.0',
        'title':'Authentication risk',
        'description':'Review repeated failures, multi-account failures, denied successes and success-after-failure patterns.',
        'required_sources':('authentication',),
        'rule_ids':(
            'repeated-account-failures-10-in-300s',
            'multi-account-failures-10-accounts-5-in-300s',
            'reported-unauthorized-authentication',
            'success-after-repeated-failures',
        ),
    },
    'remote-execution-spread':{
        'version':'1.1.0',
        'title':'Remote execution and spread',
        'description':'Review authenticated remote-execution chains and repeated process spread across supplied assets.',
        'required_sources':('process','network'),
        'rule_ids':(
            'authenticated-remote-execution-chain-in-300s',
            'same-process-multisource-spread-in-300s',
        ),
    },
    'file-and-integrity-changes':{
        'version':'1.1.0',
        'title':'File and integrity changes',
        'description':'Review bulk file changes with reported ransom or backup indicators and kernel or boot integrity assertions.',
        'required_sources':('file','kernel','boot'),
        'rule_ids':(
            'bulk-file-change-with-ransom-or-backup-indicator',
            'reported-kernel-or-boot-integrity-violation',
        ),
    },
    'assessment-and-novel-behavior':{
        'version':'1.1.0',
        'title':'Assessment and novel behavior',
        'description':'Review reported authorized assessment sequences and source-reported novel process behavior; neither proves exploitation.',
        'required_sources':('process',),
        'rule_ids':(
            'authorized-assessment-sequence-300s',
            'novel-process-exploit-like-chain-300s',
        ),
    },
}


def select_for_events(events):
    """Choose by the declared event types, never by which plans happen to be approved."""
    kinds={event['kind'] for event in events}
    if not kinds:
        raise ValueError('events_required')
    if kinds <= {'auth_failure','auth_success'}:
        return 'authentication-risk'
    if kinds <= {'file_write','file_rename','ransom_note','backup_disabled',
                 'kernel_integrity_violation','boot_integrity_violation'}:
        return 'file-and-integrity-changes'
    if kinds <= {'remote_execution','network_connection','process_start','auth_success'}:
        return 'remote-execution-spread'
    if kinds <= {'reconnaissance','vulnerability_probe','exploit_attempt','payload_execution',
                 'process_start','script_execution','network_connection','privilege_change',
                 'secret_access','persistence_change','memory_execution','security_control_tamper',
                 'novel_process_behavior'}:
        return 'assessment-and-novel-behavior'
    return 'all-local-patterns'


def manifest(playbook_id):
    if type(playbook_id) is not str or playbook_id not in PLAYBOOKS:
        raise ValueError('unknown_hunt_playbook')
    playbook=PLAYBOOKS[playbook_id]
    return dict(id=playbook_id,version=playbook['version'],title=playbook['title'],
        rule_ids=list(playbook['rule_ids']),required_sources=list(playbook['required_sources']),registry_version=REGISTRY_VERSION,
        source_scope='supplied_case_events_only',max_events=MAX_EVENTS,
        max_source_evidence=MAX_SOURCE_EVIDENCE,network_queries=0,model_calls=0,
        external_actions=0)


def list_playbooks():
    return [dict(id=key,version=value['version'],title=value['title'],description=value['description'],
        required_sources=list(value['required_sources'])) for key,value in PLAYBOOKS.items()]
