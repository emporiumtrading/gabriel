"""Two-party offline replay of saved provider outputs and reviewer adjudications."""
import argparse
import json
from pathlib import Path
import re

from gabriel.identity import model_evaluation as models
from gabriel.identity.checkpoints import read_document
from testing.gabriel_identity.specialist_benchmark import comparison
from testing.gabriel_identity.specialist_history import authenticate, publish, require, seal

RECORD = 'gabriel-saved-model-evaluation-v1'
WITNESS = 'gabriel-saved-model-review-v1'


def snapshot(corpus, bundle, parent):
    models.fields(bundle, 'configuration runs reviews')
    require(parent is None or (type(parent) is str and re.fullmatch('[a-f0-9]{64}', parent)),
            'invalid predecessor')
    score = models.evaluate(corpus, bundle['configuration'], bundle['runs'], bundle['reviews'])
    expected = {case['id'] for case in corpus['cases'] if case['split'] == 'held_out'}
    require(expected and all({row['case_id'] for row in bundle[field]} == expected
                             for field in ('runs', 'reviews')), 'incomplete historical bundle')
    # Keep the original data in the private input store. Bind every field, including ordering,
    # reviewer identity, verdicts, provider labels and model parameters, without exporting them.
    return dict(purpose=RECORD, predecessor=parent, corpus_sha256=score['corpus_sha256'],
                bundle_sha256=models.digest(bundle), configuration_sha256=score['configuration_sha256'],
                runs_sha256=score['runs_sha256'], reviews_sha256=score['reviews_sha256'],
                evaluator=score['version'], result_sha256=models.digest(score), metrics=score['metrics'],
                completed=score['completed'], gate=score['automated_gate'])


def record(corpus, bundle, policy, pin, secret, parent=None):
    return seal(policy, pin, secret, [], snapshot(corpus, bundle, parent))


def checked(corpus, bundle, policy, pin, log, head, *, witnessed):
    authenticate(policy, pin, log, head)
    require(len(log) == (2 if witnessed else 1), 'unexpected history length')
    saved = log[0]['event']['payload']
    require(saved['purpose'] == RECORD and saved['corpus_sha256'] == models.digest(corpus)
            and saved['bundle_sha256'] == models.digest(bundle), 'substituted inputs')
    if witnessed:
        require(log[1]['event']['payload'] == dict(purpose=WITNESS, snapshot_sha256=models.digest(saved)),
                'review binding mismatch')
    current = snapshot(corpus, bundle, saved['predecessor'])
    return saved, current


def attest(corpus, bundle, policy, pin, log, head, secret):
    saved, current = checked(corpus, bundle, policy, pin, log, head, witnessed=False)
    require(models.digest(saved) == models.digest(current), 'changed evaluation')
    return seal(policy, pin, secret, log, dict(purpose=WITNESS, snapshot_sha256=models.digest(saved)))


def replay(corpus, bundle, policy, pin, log, head):
    saved, current = checked(corpus, bundle, policy, pin, log, head, witnessed=True)
    return dict(head=head, recorded=saved, current=current, changed=models.digest(saved) != models.digest(current),
                production_admitted=False, provider_contacted=False)


def compare(corpus, policy, pin, previous, candidate):
    """Verify both separately pinned versions before attributing deltas to configuration changes."""
    baseline, old_log, old_head = previous
    updated, new_log, new_head = candidate
    old = replay(corpus, baseline, policy, pin, old_log, old_head)
    new = replay(corpus, updated, policy, pin, new_log, new_head)
    require(new['recorded']['predecessor'] == old_head, 'unlinked versions')
    require(not old['changed'] and not new['changed'], 'evaluation drift; replay separately')
    return dict(previous_head=old_head, candidate_head=new_head,
                comparison=comparison(corpus, baseline, updated), production_admitted=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for action in ('record', 'attest', 'replay', 'compare'):
        cmd = commands.add_parser(action)
        for name in ('corpus', 'bundle', 'policy'):
            cmd.add_argument(name, type=Path)
        cmd.add_argument('--policy-sha256', required=True)
        if action == 'record':
            cmd.add_argument('--predecessor')
        else:
            cmd.add_argument('--history', type=Path, required=True)
            cmd.add_argument('--head', required=True)
        if action == 'compare':
            cmd.add_argument('--previous-bundle', type=Path, required=True)
            cmd.add_argument('--previous-history', type=Path, required=True)
            cmd.add_argument('--previous-head', required=True)
        if action in ('record', 'attest'):
            cmd.add_argument('--secret', type=Path, required=True)
            cmd.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        load = models.load_json
        corpus, bundle, policy = load(args.corpus), load(args.bundle), load(args.policy)
        pin = args.policy_sha256
        if args.command == 'record':
            log = record(corpus, bundle, policy, pin, read_document(args.secret, private=True), args.predecessor)
        else:
            log = load(args.history)
            if args.command == 'compare':
                return compare(corpus, policy, pin,
                               (load(args.previous_bundle), load(args.previous_history), args.previous_head),
                               (bundle, log, args.head))
            if args.command == 'replay':
                return replay(corpus, bundle, policy, pin, log, args.head)
            log = attest(corpus, bundle, policy, pin, log, args.head, read_document(args.secret, private=True))
        publish(args.output, log)
        return dict(head=models.digest(log[-1]))
    except (KeyError, ValueError, TypeError, OSError, RecursionError):
        parser.error('model history denied; check files, coverage, policy, signatures and head pins')


if __name__ == '__main__':
    print(json.dumps(main(), sort_keys=True))
