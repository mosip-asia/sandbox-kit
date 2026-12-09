#!/usr/bin/env python3
"""Plan bootstrap into protected storage; publish only a checked action summary."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


DNS_READ = {'route53:GetHostedZone', 'route53:ListResourceRecordSets'}
DNS_CHANGES = {'CREATE', 'UPSERT', 'DELETE'}


def dns_statement_problems(label, actions, resources, condition, dns):
    """A Route 53 statement is allowed only as one of the three exact statements an environment with dns_records gets:
    read the one configured zone, read a change, and change only that zone's apex and wildcard A records."""
    if dns is None:
        return [label + ': Route 53 access without dns_records and a hosted zone in the config']
    zone = 'arn:aws:route53:::hostedzone/' + dns['zone_id']
    normalized = {('\\052.' + name[2:]) if name.startswith('*.') else name for name in dns['names']}
    if set(actions) == DNS_READ:
        return [] if resources == [zone] and not condition else [label + ': DNS read outside the configured zone']
    if set(actions) == {'route53:ListHostedZones', 'route53:ListHostedZonesByName'}:
        return [] if resources == ['*'] and not condition else [label + ': zone lookup is not the exact unscoped list']
    if set(actions) == {'route53:GetChange'}:
        return [] if resources == ['arn:aws:route53:::change/*'] and not condition else [label + ': unexpected change-status scope']
    if set(actions) == {'route53:ChangeResourceRecordSets'} and resources == [zone]:
        values = condition.get('ForAllValues:StringEquals', {})
        if (set(condition) == {'ForAllValues:StringEquals'}
                and set(values.get('route53:ChangeResourceRecordSetsNormalizedRecordNames', [])) == normalized
                and values.get('route53:ChangeResourceRecordSetsRecordTypes') == ['A']
                and set(values.get('route53:ChangeResourceRecordSetsActions', [])) <= DNS_CHANGES
                and set(values) == {'route53:ChangeResourceRecordSetsNormalizedRecordNames',
                                    'route53:ChangeResourceRecordSetsRecordTypes', 'route53:ChangeResourceRecordSetsActions'}):
            return []
        challenge = {'_acme-challenge.' + name[2:] for name in dns['names'] if name.startswith('*.')}
        if (set(condition) == {'ForAllValues:StringEquals'} and challenge
                and set(values.get('route53:ChangeResourceRecordSetsNormalizedRecordNames', [])) == challenge
                and values.get('route53:ChangeResourceRecordSetsRecordTypes') == ['TXT']
                and set(values.get('route53:ChangeResourceRecordSetsActions', [])) <= {'UPSERT', 'DELETE'}
                and set(values) == {'route53:ChangeResourceRecordSetsNormalizedRecordNames',
                                    'route53:ChangeResourceRecordSetsRecordTypes', 'route53:ChangeResourceRecordSetsActions'}):
            return []
        return [label + ': DNS changes are not limited to the environment\'s own A records and ACME challenge TXT records']
    return [label + ': Route 53 action or resource outside the environment\'s own records']


def foundation_policy_problems(policy, region, environment_id, foundation_permissions, dns=None, account_id=None):
    """Why a foundation policy exceeds its narrow EC2 scope; an empty list means it stays inside it.

    Allowed: ec2 actions (only ec2:Describe* may be a wildcard) and servicequotas:GetServiceQuota, every statement pinned to
    the configured region, and every mutating statement either tagged to this environment or limited to the approved AMI,
    subnet, VPC and network interfaces. IAM, S3 and every other service are refused."""
    problems = []
    read_only = lambda action: action.startswith('ec2:Describe') or action in ('ec2:GetConsoleOutput', 'servicequotas:GetServiceQuota')
    approved = {foundation_permissions['vpc_id'], foundation_permissions['private_subnet_id']} if foundation_permissions else set()
    for number, statement in enumerate(policy['Statement']):
        label = statement.get('Sid', str(number))
        actions = statement['Action'] if isinstance(statement['Action'], list) else [statement['Action']]
        resources = statement['Resource'] if isinstance(statement['Resource'], list) else [statement['Resource']]
        condition = statement.get('Condition', {})
        if statement.get('Effect') != 'Allow' or 'NotAction' in statement or 'NotResource' in statement:
            problems.append(label + ': only plain Allow statements')
        if actions and all(action.startswith('route53:') for action in actions):
            problems.extend(dns_statement_problems(label, actions, resources, condition, dns))
            continue
        for action in actions:
            if not (action.startswith('ec2:') or action == 'servicequotas:GetServiceQuota'):
                problems.append(label + ': action outside ec2 and the EC2 quota read: ' + action)
            if '*' in action and action != 'ec2:Describe*':
                problems.append(label + ': wildcard action ' + action)
            if action == 'servicequotas:GetServiceQuota':
                quota_arn = ('arn:aws:servicequotas:' + region + ':' + account_id + ':ec2/L-1216C47A'
                             if isinstance(account_id, str) else None)
                if quota_arn is None or resources != [quota_arn]:
                    problems.append(label + ': quota read is not limited to the registered EC2 quota')
        if condition.get('StringEquals', {}).get('aws:RequestedRegion') != region:
            problems.append(label + ': not pinned to ' + region)
        if all(read_only(action) for action in actions):
            continue
        tags = {value for key, value in condition.get('StringEquals', {}).items() if key.endswith('/KitEnvironment')}
        if tags:
            if tags != {environment_id}:
                problems.append(label + ': tagged for another environment')
            continue
        if any('*' == resource or resource.endswith(':*/*') or resource.endswith(':*') for resource in resources):
            problems.append(label + ': mutating statement is neither tagged nor limited to approved resources')
        elif not all(resource.rsplit('/', 1)[-1] in approved | {'*'} or '::image/ami-' in resource or ':network-interface/*' in resource
                     for resource in resources):
            problems.append(label + ': mutating statement names resources outside the approved set')
    return problems


DNS_SIDS = {'ReadDnsZone', 'ReadDnsChange', 'ManageOwnDnsRecords'}


def gains_only_dns_statements(before, after):
    """True when an in-place policy update keeps the role, name and every existing statement unchanged and only adds
    the three Route 53 statements (which foundation_policy_problems then checks against the configured zone)."""
    if any(before.get(key) != after.get(key) for key in set(before) | set(after) if key not in ('policy', 'id')):
        return False
    old, new = json.loads(before['policy'])['Statement'], json.loads(after['policy'])['Statement']
    kept = [statement for statement in new if statement.get('Sid') not in DNS_SIDS]
    added = [statement.get('Sid') for statement in new if statement.get('Sid') in DNS_SIDS]
    return kept == old and sorted(added) == sorted(DNS_SIDS)


ACME_SIDS = {'ManageOwnAcmeChallenge', 'FindDnsZone'}


def gains_only_acme_statements(before, after):
    """True when an in-place update keeps the role, name and every existing statement unchanged and only adds the two
    certificate-issuance statements (which foundation_policy_problems then checks against the configured zone)."""
    if any(before.get(key) != after.get(key) for key in set(before) | set(after) if key not in ('policy', 'id')):
        return False
    old, new = json.loads(before['policy'])['Statement'], json.loads(after['policy'])['Statement']
    kept = [statement for statement in new if statement.get('Sid') not in ACME_SIDS]
    added = [statement.get('Sid') for statement in new if statement.get('Sid') in ACME_SIDS]
    return kept == old and sorted(added) == sorted(ACME_SIDS)


def gains_only_quota_statement(before, after, region, account_id):
    """Allow only the exact regional EC2 standard-quota read to be added."""
    if any(before.get(key) != after.get(key) for key in set(before) | set(after) if key not in ('policy', 'id')):
        return False
    old = json.loads(before['policy'])['Statement']
    new = json.loads(after['policy'])['Statement']
    added = [statement for statement in new if statement.get('Sid') == 'ReadEc2StandardQuota']
    kept = [statement for statement in new if statement.get('Sid') != 'ReadEc2StandardQuota']
    expected = {'Sid': 'ReadEc2StandardQuota', 'Effect': 'Allow', 'Action': 'servicequotas:GetServiceQuota',
                'Resource': 'arn:aws:servicequotas:' + region + ':' + account_id + ':ec2/L-1216C47A',
                'Condition': {'StringEquals': {'aws:RequestedRegion': region}}}
    return kept == old and added == [expected]


VPN_DOCUMENT = 'SandboxKit-VpnPeers'


def vpn_access_statements(region, account_id, shared_base_id):
    """The only SSM access an environment role has: the VPN peer document, on the gateway of the registered shared base, and the command result.
    terraform/bootstrap/vpn-access-policy.tf must produce exactly this."""
    pinned = {'aws:RequestedRegion': region}
    return [
        {'Sid': 'RunVpnPeerDocument', 'Effect': 'Allow', 'Action': 'ssm:SendCommand',
         'Resource': 'arn:aws:ssm:%s:%s:document/%s' % (region, account_id, VPN_DOCUMENT), 'Condition': {'StringEquals': pinned}},
        {'Sid': 'TargetOnlyTheGateway', 'Effect': 'Allow', 'Action': 'ssm:SendCommand', 'Resource': 'arn:aws:ec2:%s:%s:instance/*' % (region, account_id),
         'Condition': {'StringEquals': dict(pinned, **{'ssm:resourceTag/KitRole': 'wireguard', 'ssm:resourceTag/KitSharedBase': shared_base_id})}},
        {'Sid': 'ReadVpnPeerResult', 'Effect': 'Allow', 'Action': 'ssm:GetCommandInvocation', 'Resource': '*', 'Condition': {'StringEquals': pinned}},
    ]


def vpn_access_policy_problems(policy, region, account_id, shared_base_id):
    """Empty when the policy is exactly the three VPN statements; anything wider or different is reported."""
    if policy.get('Statement') == vpn_access_statements(region, account_id, shared_base_id):
        return []
    return ['VPN access policy is not exactly the peer document on the registered gateway plus the result read']


def shared_document_statements(region, account_id):
    """The only SSM access the shared-base role has: read and update the one VPN peer document. terraform/bootstrap/shared-document-policy.tf must produce exactly this."""
    arn, pinned = 'arn:aws:ssm:%s:%s:document/%s' % (region, account_id, VPN_DOCUMENT), {'StringEquals': {'aws:RequestedRegion': region}}
    return [
        {'Sid': 'ReadVpnPeerDocument', 'Effect': 'Allow', 'Resource': arn, 'Condition': pinned,
         'Action': ['ssm:DescribeDocument', 'ssm:DescribeDocumentPermission', 'ssm:GetDocument', 'ssm:ListDocumentVersions', 'ssm:ListTagsForResource']},
        {'Sid': 'UpdateVpnPeerDocument', 'Effect': 'Allow', 'Resource': arn, 'Condition': pinned,
         'Action': ['ssm:UpdateDocument', 'ssm:UpdateDocumentDefaultVersion', 'ssm:AddTagsToResource', 'ssm:RemoveTagsFromResource']},
    ]


def shared_document_policy_problems(policy, region, account_id):
    """Empty when the policy is exactly the read and update statements for the one document."""
    if policy.get('Statement') == shared_document_statements(region, account_id):
        return []
    return ['shared-base document policy is not exactly read and update of the VPN peer document']


def shared_gateway_statements(region, account_id, shared_base_id):
    """What the shared-base role may do to the gateway for Deploy and Destroy: look, and start and stop that one instance.
    terraform/bootstrap/shared-gateway-policy.tf must produce exactly this. No termination, network, route, NAT, address, SSM document or IAM action."""
    region_only = {'StringEquals': {'aws:RequestedRegion': region}}
    return [
        {'Sid': 'ReadGatewayState', 'Effect': 'Allow', 'Resource': '*', 'Condition': region_only,
         'Action': ['ec2:DescribeInstances', 'ec2:DescribeInstanceStatus', 'ec2:DescribeAddresses', 'ssm:DescribeInstanceInformation']},
        {'Sid': 'StartAndStopTheGateway', 'Effect': 'Allow', 'Resource': 'arn:aws:ec2:%s:%s:instance/*' % (region, account_id),
         'Condition': {'StringEquals': {'aws:RequestedRegion': region, 'ec2:ResourceTag/KitSharedBase': shared_base_id, 'ec2:ResourceTag/KitRole': 'wireguard'}},
         'Action': ['ec2:StartInstances', 'ec2:StopInstances']},
    ]


def shared_gateway_policy_problems(policy, region, account_id, shared_base_id):
    """Empty when the policy is exactly the gateway and document statements."""
    if policy.get('Statement') == shared_gateway_statements(region, account_id, shared_base_id):
        return []
    return ['shared-base gateway policy is not exactly look, start and stop of the gateway']


def expected_resource_count(inputs, registered):
    """Resources the bootstrap plan must hold: six state-bucket and OIDC resources, a role and a state policy for
    each environment and the shared base, a VPN access policy for each environment, the shared base's document and gateway policies, and (only with foundation_permissions) one foundation policy for the
    reference environment plus one selection policy for every other environment."""
    ids = inputs["environment_ids"]
    count = 6 + 2 * (len(ids) + 1) + len(ids) + 2     # + one VPN access policy for each environment role, + the shared base's document policy, + its gateway policy
    if inputs.get("foundation_permissions") is not None:
        reference = [i for i in ids if registered[i]["profile"] == "rdi-reference"]
        count += len(reference) + len([i for i in ids if i not in reference])
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inputs", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--allow-immutable-subject-upgrade", action="store_true",
                   help="Permit only a role's exact legacy-to-immutable subject correction")
    args = p.parse_args()
    kit = Path(__file__).resolve().parents[2]
    inputs = args.inputs.resolve()
    config = json.loads(inputs.read_text())
    private = inputs.parent
    planfile = private / f"reviewed-{uuid.uuid4().hex}.tfplan"
    env = dict(os.environ)
    for name in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_DEFAULT_PROFILE"]:
        env.pop(name, None)
    identity = json.loads(subprocess.check_output([
        "aws", "sts", "get-caller-identity", "--profile", config["aws_profile"],
        "--region", config["region"], "--output", "json"
    ], env=env))
    if identity["Account"] != config["account_id"]:
        raise ValueError("Account mismatch; no plan permitted")
    command = ["terraform", "-chdir=terraform/bootstrap", "plan", "-input=false", "-no-color",
               f"-var-file={inputs}", f"-out={planfile}", "-detailed-exitcode"]
    result = subprocess.run(command, cwd=kit, env=env, text=True, capture_output=True)
    log = planfile.with_suffix(".log")
    log.write_text(result.stdout + result.stderr)
    log.chmod(0o600)
    if result.returncode not in (0, 2):
        raise RuntimeError(f"Plan failed; inspect protected log {log}")
    planfile.chmod(0o600)
    plan = json.loads(subprocess.check_output([
        "terraform", "-chdir=terraform/bootstrap", "show", "-json", str(planfile)
    ], cwd=kit, env=env))
    changes = plan["resource_changes"]
    expected_types = {"aws_s3_bucket", "aws_s3_bucket_versioning", "aws_s3_bucket_server_side_encryption_configuration",
                      "aws_s3_bucket_public_access_block", "aws_s3_bucket_policy", "aws_iam_openid_connect_provider",
                      "aws_iam_role", "aws_iam_role_policy"}
    sys.path.insert(0, str(kit / "scripts/implementation"))
    from kit_environments import dns_records, load
    expected_count = expected_resource_count(config, load()["environments"])
    if len(changes) != expected_count:
        raise ValueError("Unexpected bootstrap resource count")
    for r in changes:
        actions = r['change']['actions']
        upgrade = args.allow_immutable_subject_upgrade and r['type'] == 'aws_iam_role' and actions == ['update']
        dns_update = (r["type"] == "aws_iam_role_policy" and r["address"].startswith("aws_iam_role_policy.foundation")
                      and actions == ["update"] and gains_only_dns_statements(r["change"]["before"], r["change"]["after"]))
        quota_update = (r["type"] == "aws_iam_role_policy" and r["address"] == "aws_iam_role_policy.foundation[0]"
                        and actions == ["update"] and gains_only_quota_statement(
                            r["change"]["before"], r["change"]["after"], config["region"], config["account_id"]))
        acme_update = (r["type"] == "aws_iam_role_policy" and r["address"].startswith("aws_iam_role_policy.foundation")
                       and actions == ["update"] and gains_only_acme_statements(r["change"]["before"], r["change"]["after"]))
        if r["type"] not in expected_types or (actions not in (["create"], ["no-op"]) and not upgrade and not dns_update and not quota_update and not acme_update):
            raise ValueError(f"Unexpected action: {r['address']}")
        after = r["change"]["after"]
        if r["type"] == "aws_iam_role":
            statement = json.loads(after["assume_role_policy"])["Statement"][0]
            owner, repo = config['github_repository'].split('/')
            expected = {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": f"repo:{owner}@{config['github_owner_id']}/{repo}@{config['github_repository_id']}:ref:refs/heads/{config['github_branch']}"}
            if statement["Condition"]["StringEquals"] != expected:
                raise ValueError("Unexpected OIDC trust scope")
            if upgrade:
                before = dict(r['change']['before'])
                previous = json.loads(before['assume_role_policy'])
                legacy = f"repo:{config['github_repository']}:ref:refs/heads/{config['github_branch']}"
                if previous['Statement'][0]['Condition']['StringEquals']['token.actions.githubusercontent.com:sub'] != legacy:
                    raise ValueError('Upgrade requires the exact legacy subject')
                previous['Statement'][0]['Condition']['StringEquals']['token.actions.githubusercontent.com:sub'] = expected['token.actions.githubusercontent.com:sub']
                if previous != json.loads(after['assume_role_policy']):
                    raise ValueError('Only the subject may change within the trust policy')
                before.pop('assume_role_policy')
                remaining = dict(after)
                remaining.pop('assume_role_policy')
                if before != remaining:
                    raise ValueError('Unexpected role changes beyond the subject correction')
        if r["type"] == "aws_iam_role_policy" and r["address"].startswith("aws_iam_role_policy.vpn_access"):
            problems = vpn_access_policy_problems(json.loads(after["policy"]), config["region"], config["account_id"], config["shared_base_id"])
            if problems:
                raise ValueError("VPN access policy exceeds its scope: " + "; ".join(problems))
        elif r["type"] == "aws_iam_role_policy" and r["address"] == "aws_iam_role_policy.shared_document":
            problems = shared_document_policy_problems(json.loads(after["policy"]), config["region"], config["account_id"])
            if problems:
                raise ValueError("Shared-base document policy exceeds its scope: " + "; ".join(problems))
        elif r["type"] == "aws_iam_role_policy" and r["address"] == "aws_iam_role_policy.shared_gateway":
            problems = shared_gateway_policy_problems(json.loads(after["policy"]), config["region"], config["account_id"], config["shared_base_id"])
            if problems:
                raise ValueError("Shared-base gateway policy exceeds its scope: " + "; ".join(problems))
        elif r["type"] == "aws_iam_role_policy" and r["address"].startswith("aws_iam_role_policy.foundation"):
            registered = load()["environments"]
            reference = next((i for i in config["environment_ids"] if registered[i]["profile"] == "rdi-reference"), None)
            environment_id = r["index"] if r["address"].startswith("aws_iam_role_policy.foundation_selection") else reference
            problems = foundation_policy_problems(json.loads(after["policy"]), config["region"], environment_id,
                                                  config.get("foundation_permissions"), dns_records(environment_id), config["account_id"])
            if problems:
                raise ValueError("Foundation policy exceeds its scope: " + "; ".join(problems))
        elif r["type"] == "aws_iam_role_policy":
            for statement in json.loads(after["policy"])["Statement"]:
                actions = statement["Action"]
                if isinstance(actions, str):
                    actions = [actions]
                if not all(a.startswith("s3:") and a != "s3:*" for a in actions):
                    raise ValueError("Bootstrap Actions role must have only scoped state/guard access")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({
        "result": "reviewed", "command": command, "exit_code": result.returncode,
        "actions": {r["address"]: r["change"]["actions"] for r in changes},
        "protected_plan": str(planfile), "plan_sha256": sha(planfile),
        "source_sha256": sha(kit / "terraform/bootstrap/main.tf"),
        "inputs_sha256": sha(inputs), "provider_lock_sha256": sha(kit / "terraform/bootstrap/.terraform.lock.hcl"),
        "review": "Expected resource types/count; create/no-op or explicitly checked immutable-subject upgrade only; exact immutable repo/branch OIDC trust; scoped S3 state/guard policies; zero compute",
    }, indent=2) + "\n")
    print(f"PASS: {len(changes)} reviewed bootstrap resources; plan exit {result.returncode}; no apply")


if __name__ == "__main__":
    main()
