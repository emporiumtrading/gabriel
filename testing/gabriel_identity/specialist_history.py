"""Record, reconcile and replay local specialist decisions without a database or provider."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from gabriel.identity import model_evaluation as models, specialist_analysis as rules
from gabriel.identity.checkpoints import read_document
from gabriel.identity.specialist_collaboration import synthesize
from gabriel.identity.specialist_contracts import ROLES
from testing.gabriel_identity.specialist_benchmark import reconcile

POLICY = 'gabriel-specialist-review-policy-v1'
SECRET = 'gabriel-specialist-history-key-v1'
PROTOCOL = 'gabriel-specialist-history-v1'
LIMIT = 512


def require(ok, message):
    if not ok:
        raise ValueError(message)


def public_hex(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def keypair():
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex()
    return dict(purpose=SECRET, private=private), public_hex(key)


def pinned(policy, pin):
    models.fields(policy, 'purpose recorder reviewers')
    require(policy['purpose'] == POLICY and models.digest(policy) == pin, 'policy pin mismatch')
    reviewers = policy['reviewers']
    require(type(reviewers) is list and 1 <= len(reviewers) <= 64, 'reviewers required')
    keys = [policy['recorder'], *reviewers]
    require(all(type(k) is str and re.fullmatch('[0-9a-f]{64}', k) for k in keys)
            and len(set(keys)) == len(keys), 'distinct reviewer and recorder keys required')


def capture(document):
    rules.validate_document(document, document['case_id'])
    reference = 'evidence/' + document['facts'][0]['evidence_id']
    decisions = {role: rules.analyze(role, document, reference) for role in sorted(ROLES)}
    collaboration = synthesize([dict(role=r, result=v) for r, v in decisions.items()])
    review = reconcile(document, decisions)
    issues = []
    for item in review['conflicts']:
        issues.append(dict(type='evidence', **item))
    for item in collaboration['disagreements']:
        issues.append(dict(type='role_difference', dimension=item['dimension'],
                           groups=item['roles_by_value']))
    for role, reason in review['flags']:
        issues.append(dict(type='citation', role=role, reason=reason))
    for role, outcome in decisions.items():
        for index, contradiction in enumerate(outcome['contradictions']):
            issues.append(dict(type='role_contradiction', role=role, index=index,
                               statement_sha256=models.digest(contradiction)))
    return dict(source_sha256=models.digest(document), rules=rules.VERSION, contract=rules.CONTRACT,
                outcomes=decisions, issues={models.digest(item): item for item in issues})


def seal(policy, pin, secret, history, payload):
    pinned(policy, pin)
    models.fields(secret, 'purpose private')
    require(secret['purpose'] == SECRET, 'dedicated history key required')
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(secret['private']))
    signer = public_hex(key)
    require(signer in (policy['reviewers'] if history else [policy['recorder']]), 'wrong signing role')
    require(len(history) < LIMIT, 'history limit reached')
    event = dict(purpose=PROTOCOL, policy_sha256=pin, index=len(history), signer=signer,
                 previous=models.digest(history[-1]) if history else None,
                 recorded_at=datetime.now(timezone.utc).isoformat(), payload=payload)
    entry = dict(event=event, signature=key.sign(models.canonical(event)).hex())
    updated = history + [entry]
    require(len(models.canonical(updated)) + 1 <= models.LIMIT, 'history too large')
    return updated


def record(document, policy, pin, secret):
    return seal(policy, pin, secret, [], capture(document))


def validate_resolution(issues, resolution):
    models.fields(resolution, 'issue decision rationale')
    issue = issues.get(resolution['issue'])
    require(issue is not None, 'unknown issue')
    note = resolution['rationale']
    require(type(note) is str and 1 <= len(note.strip()) <= 1200 and len(note) <= 1200, 'invalid rationale')
    decision = resolution['decision']
    allowed = {'defer', 'reopen', 'retain_uncertainty'}
    if issue['type'] == 'evidence':
        allowed.update('prefer_source_' + str(index) for index in issue['positions'])
    elif issue['type'] == 'role_difference':
        allowed.update('prefer_state_' + state for state in issue['groups'])
    require(decision in allowed, 'decision outside recorded alternatives')


def authenticate(policy, pin, history, head):
    """Authenticate every entry and the externally retained head before interpreting history."""
    pinned(policy, pin)
    require(type(history) is list and 1 <= len(history) <= LIMIT, 'missing or oversized history')
    require(models.digest(history[-1]) == head, 'history head mismatch')
    previous = None
    for index, entry in enumerate(history):
        models.fields(entry, 'event signature')
        event = entry['event']
        models.fields(event, 'purpose policy_sha256 index signer previous recorded_at payload')
        require(event['purpose'] == PROTOCOL and type(event['index']) is int and event['index'] == index
                and event['previous'] == previous and event['policy_sha256'] == pin, 'history link mismatch')
        key = event['signer']
        require(key in (policy['reviewers'] if index else [policy['recorder']]), 'unauthorized signer')
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
                bytes.fromhex(entry['signature']), models.canonical(event))
        except InvalidSignature:
            raise ValueError('invalid history signature') from None
        previous = models.digest(entry)


def verify(document, policy, pin, history, head, *, through=None):
    authenticate(policy, pin, history, head)
    if through is None:
        through = len(history) - 1
    require(type(through) is int and 0 <= through < len(history), 'unknown revision')
    latest = {}
    for index, entry in enumerate(history):
        event = entry['event']
        key = event['signer']
        payload = event['payload']
        if index == 0:
            original = payload
            models.fields(original, 'source_sha256 rules contract outcomes issues')
            require(original['source_sha256'] == models.digest(document)
                    and set(original['outcomes']) == set(ROLES), 'incompatible source or roles')
            for identity, issue in original['issues'].items():
                require(models.digest(issue) == identity, 'issue identifier mismatch')
        else:
            validate_resolution(original['issues'], payload)
            if index <= through:
                latest[payload['issue']] = dict(index=index, decision=payload['decision'], reviewer=key)

    current = capture(document)
    drift = [role for role in sorted(ROLES) if models.digest(current['outcomes'][role])
             != models.digest(original['outcomes'][role])]
    changed = models.digest(current) != models.digest(original)
    open_issues = [key for key in sorted(original['issues'])
                   if latest.get(key, {}).get('decision', 'defer') in ('defer', 'reopen')]
    return dict(head=head, events=len(history), revision=through, recorded_rules=original['rules'],
                current_rules=current['rules'], recorded_contract=original['contract'],
                current_contract=current['contract'], changed_roles=drift, changed=changed,
                open_issues=open_issues, latest=latest, new_snapshot_required=changed,
                production_admitted=False, external_actions_authorized=False)


def append(document, policy, pin, history, head, secret, decision):
    state = verify(document, policy, pin, history, head)
    require(not state['changed'], 'capture a new snapshot before review')
    validate_resolution(history[0]['event']['payload']['issues'], decision)
    return seal(policy, pin, secret, history, decision)


def publish(path, data):
    raw = models.canonical(data) + b'\n'
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), 'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('keygen').add_argument('output', type=Path)
    sub.add_parser('pin').add_argument('policy', type=Path)
    for command in ('record', 'append', 'verify'):
        cmd = sub.add_parser(command)
        cmd.add_argument('document', type=Path)
        cmd.add_argument('policy', type=Path)
        cmd.add_argument('--policy-sha256', required=True)
        if command != 'record':
            cmd.add_argument('history', type=Path)
            cmd.add_argument('--head', required=True)
        if command != 'verify':
            cmd.add_argument('--secret', required=True, type=Path)
            cmd.add_argument('--output', required=True, type=Path)
        if command == 'verify':
            cmd.add_argument('--through', type=int)
        if command == 'append':
            cmd.add_argument('--decision', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'keygen':
            secret, key = keypair()
            publish(args.output, secret)
            return dict(public_key=key)
        policy = models.load_json(args.policy)
        if args.command == 'pin':
            pin = models.digest(policy)
            pinned(policy, pin)
            return dict(policy_sha256=pin)
        inputs = [models.load_json(args.document), policy, args.policy_sha256]
        if args.command != 'record':
            inputs.extend([models.load_json(args.history), args.head])
        if args.command == 'verify':
            return verify(*inputs, through=args.through)
        secret = read_document(args.secret, private=True)
        if args.command == 'record':
            history = record(*inputs, secret)
        else:
            history = append(*inputs, secret, models.load_json(args.decision))
        publish(args.output, history)
        return dict(head=models.digest(history[-1]), events=len(history))
    except (OSError, KeyError, TypeError, ValueError, RecursionError, rules.InvalidIdentityInput):
        parser.error('history operation denied; check policy, keys, document, decision, head and output')


if __name__ == '__main__':
    print(json.dumps(main(), sort_keys=True))
