#!/usr/bin/env python3
"""Review and gate a shared-base Terraform plan in GitHub Actions.

What a person approves is a digest, and the digest is the SHA-256 of a review document a person can read:

* the review lists every resource that changes, with its address, its actions, and each changed attribute with its real
  before and after value (so a CIDR or an IAM statement is visible, not just its name), plus the complete before and after;
* sensitive values are replaced by `{"sensitive_sha256": ...}`, so they are never written down but a change to one still
  changes the digest; values unknown until apply are marked as such;
* it also names the commit the plan came from, the digest of the inputs, and the identity of the state the plan was made
  against: the state object's S3 version and ETag and Terraform's own serial and lineage.

The workflow stores the review in the protected state bucket under the digest and prints only the digest, so the approver
reads exactly the document that was hashed: `show --review FILE --expect-sha256 DIGEST` refuses unless the file hashes to the digest
that will be approved, and then prints every changed value in full, with no truncation. The apply re-plans against the same commit, inputs and state, rebuilds the review
and applies only if its digest equals the approved one.

State identity fails closed. An S3 state object counts as absent only when AWS answers "not found" (404); an access error, a
network error, a missing version id or an unreadable Terraform state refuses. The identity is read before and after the plan
(a write in between refuses), and again under the shared guard immediately before the apply, which also leaves Terraform's own
stale-plan check as the last barrier. A plan with any delete or replace is refused outright.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys

CHANGES = ('create', 'update')
_COMMIT = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
_SHA = re.compile(r'[0-9a-f]{64}')


class Refused(ValueError):
    """Carries a fixed reason."""


def _run(argv):
    return subprocess.run(argv, capture_output=True, text=True)


def s3_identity(run, bucket, key, account):
    """{'version_id', 'etag'} of the state object, or {'absent': True} only on a confirmed 404; everything else refuses."""
    result = run(['aws', 's3api', 'head-object', '--bucket', bucket, '--key', key, '--expected-bucket-owner', account, '--output', 'json'])
    if result.returncode == 0:
        try:
            data = json.loads(result.stdout)
        except ValueError:
            raise Refused('state_unreadable') from None
        version, etag = data.get('VersionId'), data.get('ETag')
        if not version or version == 'null' or not etag:
            raise Refused('state_version_unavailable')                        # without versioning the version cannot be bound
        return {'version_id': version, 'etag': etag}
    error = result.stderr or ''
    if re.search(r'\(404\)', error) and re.search(r'Not Found|NoSuchKey', error):
        return {'absent': True}
    raise Refused('state_unreadable')                                         # 403, throttling, timeouts, DNS: unknown, so no


def terraform_identity(run, chdir):
    """Terraform's own view of the state it will use: {'serial', 'lineage'}, or {'empty': True} for a state with nothing in it."""
    result = run(['terraform', '-chdir=' + chdir, 'state', 'pull'])
    if result.returncode != 0:
        raise Refused('terraform_state_unreadable')
    if not result.stdout.strip():
        return {'empty': True}
    try:
        data = json.loads(result.stdout)
        serial, lineage = data['serial'], data['lineage']
    except (ValueError, KeyError, TypeError):
        raise Refused('terraform_state_unreadable') from None
    if type(serial) is not int or not isinstance(lineage, str) or not lineage:
        raise Refused('terraform_state_unreadable')
    return {'serial': serial, 'lineage': lineage}


def collect(run, *, bucket, key, account, chdir, commit, inputs_sha256):
    if not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        raise Refused('commit_not_given')
    if not isinstance(inputs_sha256, str) or not _SHA.fullmatch(inputs_sha256):
        raise Refused('inputs_digest_not_given')
    s3, tf = s3_identity(run, bucket, key, account), terraform_identity(run, chdir)
    if bool(s3.get('absent')) != bool(tf.get('empty')):
        raise Refused('state_views_disagree')                                  # S3 says nothing exists but Terraform holds state, or the reverse
    return {'commit': commit, 'inputs_sha256': inputs_sha256, 's3': s3, 'terraform': tf}


def _valid_identity(identity):
    if not isinstance(identity, dict) or set(identity) != {'commit', 'inputs_sha256', 's3', 'terraform'}:
        raise Refused('identity_malformed')
    if not _COMMIT.fullmatch(str(identity['commit'])) or not _SHA.fullmatch(str(identity['inputs_sha256'])):
        raise Refused('identity_malformed')
    s3, tf = identity['s3'], identity['terraform']
    if s3 != {'absent': True} and not (set(s3) == {'version_id', 'etag'} and s3['version_id'] and s3['version_id'] != 'null' and s3['etag']):
        raise Refused('state_identity_not_given')
    if tf != {'empty': True} and not (set(tf) == {'serial', 'lineage'} and type(tf['serial']) is int and tf['lineage']):
        raise Refused('state_identity_not_given')
    if (s3 == {'absent': True}) != (tf == {'empty': True}):
        raise Refused('state_views_disagree')
    return identity


def _mask(value, sensitive):
    """Replace every value marked sensitive by its digest, so it is neither written down nor allowed to change unseen."""
    if sensitive is True:
        return {'sensitive_sha256': hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()}
    if isinstance(sensitive, dict) and isinstance(value, dict):
        return {k: _mask(v, sensitive.get(k)) for k, v in value.items()}
    if isinstance(sensitive, list) and isinstance(value, list):
        return [_mask(v, sensitive[i] if i < len(sensitive) else None) for i, v in enumerate(value)]
    return value


def _flatten(value, prefix=''):
    if isinstance(value, dict) and value and 'sensitive_sha256' not in value:
        for key in sorted(value):
            yield from _flatten(value[key], prefix + '.' + key if prefix else key)
    elif isinstance(value, list) and value:
        for index, item in enumerate(value):
            yield from _flatten(item, '%s.%d' % (prefix, index))
    else:
        yield prefix, value


def _changed(before, after, unknown):
    old, new = dict(_flatten(before or {})), dict(_flatten(after or {}))
    unknown_paths = {path for path, flag in _flatten(unknown or {}) if flag is True}
    rows = []
    for path in sorted(set(old) | set(new) | unknown_paths):
        if path in unknown_paths:
            rows.append({'path': path, 'before': old.get(path), 'after': '(known after apply)'})
        elif old.get(path) != new.get(path):
            rows.append({'path': path, 'before': old.get(path), 'after': new.get(path)})
    return rows


def build_review(plan, identity, only=None, strict=False, allow=None):
    """`only` is an exact allowlist of resource addresses: a change to any other resource refuses (a run that is meant to touch one resource).
    `strict` is for a run that may only change what it names, one action at a time: it refuses an absent state (nothing here may start a shared-base state) and any change whose single action is not in `allow`
    (default: an in-place update). `allow` may add 'create' or 'delete', and only together with `only`: a delete is never accepted for a resource the run was not told to remove."""
    identity = _valid_identity(identity)
    allow = set(allow or ['update'])
    if not allow <= {'update', 'create', 'delete'} or (allow & {'create', 'delete'} and not (strict and only)):
        raise Refused('allow_not_permitted')
    if strict and identity['s3'] == {'absent': True}:
        raise Refused('state_absent')
    changes = []
    for change in plan.get('resource_changes', []):
        body = change['change']
        actions = list(body['actions'])
        if actions in (['no-op'], ['read']):
            continue
        if actions == ['delete'] and 'delete' in allow and strict and only is not None and change['address'] in only:
            pass                                                              # the one resource this run was told to remove
        elif any(action not in CHANGES for action in actions):
            raise Refused('destructive_change:' + change['address'])          # delete, or replace (delete and create)
        if only is not None and change['address'] not in only:
            raise Refused('unexpected_change:' + change['address'])           # outside what this run may change
        if strict and (len(actions) != 1 or actions[0] not in allow):
            raise Refused(('not_an_update:' if allow == {'update'} else 'action_not_allowed:') + change['address'])
        before = _mask(body.get('before'), body.get('before_sensitive'))
        after = _mask(body.get('after'), body.get('after_sensitive'))
        changes.append({'address': change['address'], 'actions': actions, 'changed': _changed(before, after, body.get('after_unknown')),
                        'before': before, 'after': after, 'after_unknown': body.get('after_unknown')})
    changes.sort(key=lambda row: row['address'])
    document = {'schema': 1, 'identity': identity, 'changes': changes}
    raw = (json.dumps(document, sort_keys=True, indent=1, default=str) + '\n').encode()
    return {'document': document, 'raw': raw, 'sha256': hashlib.sha256(raw).hexdigest()}


def _value_text(value, indent='            '):
    """A value whole and readable: a string that holds JSON (an IAM policy) is expanded one field per line; nothing is cut."""
    if isinstance(value, str) and value.lstrip()[:1] in ('{', '['):
        try:
            value = json.loads(value)
        except ValueError:
            return json.dumps(value)
        return json.dumps(value, indent=2, sort_keys=True, default=str).replace('\n', '\n' + indent)
    if isinstance(value, (dict, list)):
        return json.dumps(value, indent=2, sort_keys=True, default=str).replace('\n', '\n' + indent)
    return json.dumps(value, default=str)


def readable(review, values=False):
    """The lines a person reads first. Without `values` (what the workflow prints) only addresses, actions and the paths that
    change; with them (`show`, on a review read from the protected store) every changed attribute with its before and after."""
    lines = []
    ident = review['document']['identity']
    lines.append('commit %s; inputs %s; state %s' % (ident['commit'][:12], ident['inputs_sha256'][:12],
                 'absent' if ident['s3'] == {'absent': True} else '%s serial %s' % (ident['s3']['version_id'], ident['terraform']['serial'])))
    for change in review['document']['changes']:
        lines.append('%s %s' % ('+'.join(change['actions']), change['address']))
        for row in change['changed']:
            # With values nothing is truncated: a long IAM policy is shown whole, one line per side, so it can be read and compared.
            lines.append('    %s:\n        before: %s\n        after:  %s' % (row['path'], _value_text(row['before']), _value_text(row['after']))
                         if values else '    %s changes' % row['path'])
    return lines


def gate_apply(plan, approved_sha256, identity, only=None, strict=False, allow=None):
    review = build_review(plan, identity, only, strict, allow)
    if not approved_sha256 or approved_sha256 != review['sha256']:
        raise Refused('not_the_approved_plan')
    return review


def _same(first, second):
    if first != second:
        raise Refused('state_changed_during_planning')


def _load(path):
    with open(path) as stream:
        return json.load(stream)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='mode', required=True)
    ident = sub.add_parser('identity')
    for name in ('bucket', 'key', 'account', 'chdir', 'commit', 'inputs-sha256', 'out'):
        ident.add_argument('--' + name, required=True)
    for name in ('plan', 'apply'):
        one = sub.add_parser(name)
        one.add_argument('--plan-json', required=True)
        one.add_argument('--identity-before', required=True)
        one.add_argument('--identity-after', required=True)
        one.add_argument('--review-out', required=True)
        one.add_argument('--only', action='append', default=None, help='allow a change to this resource address only (repeat for several)')
        one.add_argument('--strict', action='store_true', help='only in-place updates (unless --allow says otherwise), and only against a state that already exists')
        one.add_argument('--allow', action='append', choices=('update', 'create', 'delete'), default=None, help='with --strict: the single action a change may have (repeat for several); delete needs --only')
        if name == 'apply':
            one.add_argument('--approved-sha256', default='')
    show = sub.add_parser('show', help='verify a review read from the protected store against the digest you will approve, then print it whole')
    show.add_argument('--review', required=True)
    show.add_argument('--expect-sha256', required=True, help='the digest the plan run printed; nothing is shown if the file does not hash to it')
    guarded = sub.add_parser('guarded-apply')
    for name in ('bucket', 'key', 'account', 'chdir', 'identity', 'planfile'):
        guarded.add_argument('--' + name, required=True)
    args = parser.parse_args(argv)
    try:
        if args.mode == 'show':
            with open(args.review, 'rb') as stream:
                raw = stream.read()
            actual = hashlib.sha256(raw).hexdigest()
            if not _SHA.fullmatch(args.expect_sha256) or actual != args.expect_sha256:
                raise Refused('review_does_not_match_the_digest')            # nothing of the document is printed
            document = json.loads(raw)
            if document.get('schema') != 1 or not isinstance(document.get('changes'), list):
                raise Refused('review_malformed')
            print(json.dumps({'sha256': actual, 'verified': True}))
            for line in readable({'document': document}, values=True):
                print('  ' + line)
            return 0
        if args.mode == 'identity':
            value = collect(_run, bucket=args.bucket, key=args.key, account=args.account, chdir=args.chdir,
                            commit=args.commit, inputs_sha256=args.inputs_sha256)
            with open(args.out, 'w') as stream:
                json.dump(value, stream, sort_keys=True)
            print(json.dumps({'state': 'absent' if value['s3'].get('absent') else value['s3']['version_id']}))
            return 0
        if args.mode == 'guarded-apply':
            recorded = _valid_identity(_load(args.identity))
            now = collect(_run, bucket=args.bucket, key=args.key, account=args.account, chdir=args.chdir,
                          commit=recorded['commit'], inputs_sha256=recorded['inputs_sha256'])
            if now != recorded:
                raise Refused('state_changed_since_the_plan')                  # re-read under the guard, immediately before the apply
            return subprocess.run(['terraform', '-chdir=' + args.chdir, 'apply', '-input=false', args.planfile]).returncode
        before, after = _load(args.identity_before), _load(args.identity_after)
        _same(before, after)
        plan = _load(args.plan_json)
        review = build_review(plan, before, args.only, args.strict, args.allow) if args.mode == 'plan' else gate_apply(plan, args.approved_sha256, before, args.only, args.strict, args.allow)
        with open(args.review_out, 'wb') as stream:
            stream.write(review['raw'])
    except Refused as error:
        print('Shared-base plan refused: ' + str(error))
        return 1
    print(json.dumps({'changes': len(review['document']['changes']), 'sha256': review['sha256']}))
    for line in readable(review):
        print('  ' + line)
    return 0


if __name__ == '__main__':
    sys.exit(main())
