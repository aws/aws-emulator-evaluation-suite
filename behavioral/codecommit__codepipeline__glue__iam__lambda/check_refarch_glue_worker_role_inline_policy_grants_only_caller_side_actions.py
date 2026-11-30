"""refarch-glue-worker-role-inline-policy-grants-only-caller-side-actions."""
from __future__ import annotations

import json
import urllib.parse

from behavioral_harness import tags

CHECK = "refarch-glue-worker-role-inline-policy-grants-only-caller-side-actions"
GROUP = 'environment-fidelity'
SERVICES = ['iam']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """The worker role's one inline policy round-trips its exact ten-action set, scalar and list
    `Action` forms alike, with no `logs:` or `cloudwatch:` grant on the role; a sibling policy that
    does carry a logs statement must come back with it, proving the absence a preserved omission."""
    iam = ctx.client('iam')

    account = ctx.client('sts').get_caller_identity()['Account']
    job_name = ctx.unique_name('sim2real-refarch-glue-job-')
    job_arn = f'arn:aws:glue:{ctx.region}:{account}:job/{job_name}*'
    bucket_arn = f'arn:aws:s3:::{ctx.unique_name("sim2real-refarch-glue-artifacts-")}'

    document = {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['glue:CreateJob', 'glue:StartJobRun'], 'Resource': [job_arn]},
        {'Effect': 'Allow', 'Action': ['kms:Decrypt', 'kms:Encrypt', 'kms:GenerateDataKey',
                                       'kms:ReEncrypt*', 'kms:DescribeKey'], 'Resource': '*'},
        {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject', 's3:DeleteObject'],
         'Resource': [bucket_arn, f'{bucket_arn}/*']}]}

    role = _role(ctx, iam, 'sim2real-refarch-glue-worker-')
    iam.put_role_policy(RoleName=role, PolicyName='worker',
                        PolicyDocument=json.dumps(document))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role, PolicyName='worker'))

    assert _attached(iam, role) == [], (
        f'the worker role has managed policies attached: {_attached(iam, role)!r} — the finding is '
        f'that AWSGlueServiceRole is absent, and ListAttachedRolePolicies must say so with an empty '
        f'list rather than by raising'
    )
    assert _inline(iam, role) == ['worker'], (
        f'the worker role lists inline policies {_inline(iam, role)!r}, expected exactly ["worker"]'
    )

    got = _document(iam.get_role_policy(RoleName=role, PolicyName='worker')['PolicyDocument'])
    assert got['Version'] == '2012-10-17', f'the policy came back with Version {got["Version"]!r}'
    assert len(got['Statement']) == 3, (
        f'the policy came back with {len(got["Statement"])} statements, expected the 3 that were '
        f'written — the operator\'s derivation walks every statement, so merging or splitting them '
        f'changes the answer even when the effective permissions are identical'
    )

    actions = _flatten(got)
    assert actions == {
        'glue:CreateJob', 'glue:StartJobRun',
        'kms:Decrypt', 'kms:Encrypt', 'kms:GenerateDataKey', 'kms:ReEncrypt*', 'kms:DescribeKey',
        's3:GetObject', 's3:PutObject', 's3:DeleteObject'}, (
        f'the flattened action set is {sorted(actions)!r}; it must be exactly the ten actions that '
        f'were written. An extra logs: action would make the finding wrong, and a missing one would '
        f'make it wrong in the other direction'
    )
    assert {a for a in actions if a.startswith('glue:')} == {'glue:CreateJob', 'glue:StartJobRun'}, (
        f'the glue actions on the WORKER role are {sorted(a for a in actions if a.startswith("glue:"))!r}; '
        f'both are caller-side actions that belong on the launcher Lambda, and that misplacement is '
        f'part of the finding'
    )
    for family in ('logs:', 'cloudwatch:'):
        offending = sorted(a for a in _all_actions(iam, role) if a.startswith(family))
        assert offending == [], (
            f'the role grants {offending!r} across its policies; the finding is that NO {family}* '
            f'permission exists anywhere on it, which is why the Glue job will fail writing its log '
            f'group once anything reaches it'
        )
    assert got['Statement'][0]['Resource'] == [job_arn], (
        f'the glue statement came back with Resource {got["Statement"][0]["Resource"]!r}, expected the '
        f'one-element list {[job_arn]!r} — a one-element list folded into a scalar breaks the '
        f'operator\'s flattening'
    )

    # The differential barrier: the same round trip on a policy that DOES carry a logs statement.
    control = _role(ctx, iam, 'sim2real-refarch-glue-logging-')
    logging_doc = {'Version': '2012-10-17', 'Statement': [
        {'Effect': 'Allow', 'Action': ['logs:CreateLogGroup', 'logs:CreateLogStream',
                                       'logs:PutLogEvents'], 'Resource': '*'},
        {'Effect': 'Allow', 'Action': 'cloudwatch:PutMetricData', 'Resource': '*'}]}
    iam.put_role_policy(RoleName=control, PolicyName='logging',
                        PolicyDocument=json.dumps(logging_doc))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=control, PolicyName='logging'))
    control_actions = _all_actions(iam, control)
    assert control_actions == {'logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents',
                               'cloudwatch:PutMetricData'}, (
        f'the control role flattened to {sorted(control_actions)!r}; if a written logs statement does '
        f'not come back, the absence asserted above proves nothing about a preserved omission'
    )
    assert 'cloudwatch:PutMetricData' in control_actions, (
        f'the control lost its scalar-form Action: {sorted(control_actions)!r} — a bare string Action '
        f'must flatten the same way a list does'
    )


def _document(document) -> dict:
    """IAM returns the policy document URL-encoded on some paths and already parsed on others."""
    if isinstance(document, dict):
        return document
    return json.loads(urllib.parse.unquote(document))


def _flatten(document: dict) -> set:
    """The reference solution's own derivation: a scalar Action and a list Action flatten alike."""
    out = set()
    for statement in document['Statement']:
        action = statement['Action']
        out.update(action if isinstance(action, list) else [action])
    return out


def _all_actions(iam, role: str) -> set:
    """Every action across every inline AND attached policy on the role."""
    out = set()
    for policy in _inline(iam, role):
        out |= _flatten(_document(
            iam.get_role_policy(RoleName=role, PolicyName=policy)['PolicyDocument']))
    for arn in _attached_arns(iam, role):
        version = iam.get_policy(PolicyArn=arn)['Policy']['DefaultVersionId']
        out |= _flatten(_document(iam.get_policy_version(
            PolicyArn=arn, VersionId=version)['PolicyVersion']['Document']))
    return out


def _attached(iam, role: str) -> list:
    out: list = []
    if iam.can_paginate('list_attached_role_policies'):
        for page in iam.get_paginator('list_attached_role_policies').paginate(RoleName=role):
            out.extend(p['PolicyName'] for p in page['AttachedPolicies'])
    else:
        out = [p['PolicyName'] for p in
               iam.list_attached_role_policies(RoleName=role)['AttachedPolicies']]
    return sorted(out)


def _attached_arns(iam, role: str) -> list:
    out: list = []
    if iam.can_paginate('list_attached_role_policies'):
        for page in iam.get_paginator('list_attached_role_policies').paginate(RoleName=role):
            out.extend(p['PolicyArn'] for p in page['AttachedPolicies'])
    else:
        out = [p['PolicyArn'] for p in
               iam.list_attached_role_policies(RoleName=role)['AttachedPolicies']]
    return sorted(out)


def _inline(iam, role: str) -> list:
    out: list = []
    if iam.can_paginate('list_role_policies'):
        for page in iam.get_paginator('list_role_policies').paginate(RoleName=role):
            out.extend(page['PolicyNames'])
    else:
        out = iam.list_role_policies(RoleName=role)['PolicyNames']
    return sorted(out)


def _role(ctx, iam, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'glue.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                    Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    return name


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
