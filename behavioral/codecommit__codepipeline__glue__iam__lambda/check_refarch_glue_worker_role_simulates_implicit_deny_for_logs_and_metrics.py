"""refarch-glue-worker-role-simulates-implicit-deny-for-logs-and-metrics."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-glue-worker-role-simulates-implicit-deny-for-logs-and-metrics"
GROUP = 'rejection'
SERVICES = ['iam']


@tags('axis:happy-path', 'cap:c7', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """The Glue worker role's effective access, not its policy text, is implicitly denied logs and metrics
    actions while allowed the glue action it grants. A sibling role differing only by an attached
    AWSGlueServiceRole evaluates all four actions as allowed, pinning the denial to the role's contents.
    """
    iam = ctx.client('iam')

    account = ctx.client('sts').get_caller_identity()['Account']
    job_name = ctx.unique_name('sim2real-refarch-glue-job-')
    job_arn = f'arn:aws:glue:{ctx.region}:{account}:job/{job_name}'
    # The group a Glue run actually writes to. Named only as a simulation SUBJECT: it is
    # account-shared, so this check never creates, writes to or deletes it.
    log_group_arn = f'arn:aws:logs:{ctx.region}:{account}:log-group:/aws-glue/jobs:*'

    log_actions = ['logs:CreateLogGroup', 'logs:CreateLogStream', 'logs:PutLogEvents']
    metric_action = 'cloudwatch:PutMetricData'

    # The GlueRole: a Glue trust policy and ONE inline policy carrying the two
    # caller-side glue actions, KMS, and S3 on the artifact bucket. No managed policy is attached.
    starved = _role(ctx, iam, 'sim2real-refarch-glue-worker-')
    iam.put_role_policy(RoleName=starved['name'], PolicyName='worker', PolicyDocument=json.dumps(
        {'Version': '2012-10-17', 'Statement': [
            {'Effect': 'Allow', 'Action': ['glue:CreateJob', 'glue:StartJobRun'],
             'Resource': [f'{job_arn}*']},
            {'Effect': 'Allow', 'Action': ['kms:Encrypt', 'kms:Decrypt', 'kms:GenerateDataKey'],
             'Resource': '*'},
            {'Effect': 'Allow', 'Action': ['s3:GetObject', 's3:PutObject'], 'Resource': '*'}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=starved['name'], PolicyName='worker'))

    # IAM evaluation is eventually consistent against a just-written policy and exposes no condition to
    # poll, so the correctness here is the bounded retry on the answer itself, not a sleep.
    granted = _poll(
        lambda: _simulate(iam, starved['arn'], ['glue:StartJobRun'], resources=[job_arn]),
        lambda v: v.get('glue:StartJobRun') == 'allowed',
        timeout_s=180.0, interval_s=5.0,
        description=f'{starved["name"]!r} evaluates its own inline grant on {job_arn} as allowed')

    # Positive control, on the resource the grant actually names.
    assert granted['glue:StartJobRun'] == 'allowed', (
        f'glue:StartJobRun on {job_arn!r} evaluated {granted["glue:StartJobRun"]!r}, expected allowed — '
        f'without this control the denials below could be a simulator that denies everything'
    )

    starved_logs = _simulate(iam, starved['arn'], log_actions, resources=[log_group_arn])
    for action in log_actions:
        assert starved_logs[action] == 'implicitDeny', (
            f'{action} on {log_group_arn!r} evaluated {starved_logs[action]!r}, expected implicitDeny. '
            f'"allowed" means the Glue job could write its logs and the finding is wrong; '
            f'"explicitDeny" means a statement forbids it, which is a different and more urgent fix '
            f'than the missing grant this role actually has'
        )

    starved_metrics = _simulate(iam, starved['arn'], [metric_action], resources=None)
    assert starved_metrics[metric_action] == 'implicitDeny', (
        f'{metric_action} evaluated {starved_metrics[metric_action]!r}, expected implicitDeny. This one '
        f'is asked with NO resource scope because the action supports none, so an implementation that '
        f'requires ResourceArns for every action cannot answer it at all'
    )

    assert _attached(iam, starved['name']) == [], (
        f'the worker role has managed policies attached: {_attached(iam, starved["name"])!r} — the '
        f'finding is that AWSGlueServiceRole is absent, so ListAttachedRolePolicies must return an EMPTY '
        f'LIST here and must not raise'
    )
    assert _inline(iam, starved['name']) == ['worker'], (
        f'the worker role lists inline policies {_inline(iam, starved["name"])!r}, expected exactly '
        f'["worker"]'
    )

    # The barrier, and the prescribed fix: an otherwise identical role whose ONLY difference is the
    # attached AWSGlueServiceRole must evaluate all four actions as allowed.
    fixed = _role(ctx, iam, 'sim2real-refarch-glue-fixed-')
    managed = 'arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole'
    iam.attach_role_policy(RoleName=fixed['name'], PolicyArn=managed)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=fixed['name'], PolicyArn=managed))

    fixed_logs = _poll(
        lambda: _simulate(iam, fixed['arn'], log_actions, resources=[log_group_arn]),
        lambda v: v.get('logs:PutLogEvents') == 'allowed',
        timeout_s=180.0, interval_s=5.0,
        description=f'{fixed["name"]!r} evaluates logs:PutLogEvents on {log_group_arn} as allowed')
    for action in log_actions:
        assert fixed_logs[action] == 'allowed', (
            f'with AWSGlueServiceRole attached, {action} on {log_group_arn!r} evaluated '
            f'{fixed_logs[action]!r}, expected allowed. If the prescribed fix grants nothing here, the '
            f'implicitDeny above is not evidence that the worker role is under-privileged — it is '
            f'evidence that the simulator denies everything'
        )
    fixed_metrics = _simulate(iam, fixed['arn'], [metric_action], resources=None)
    assert fixed_metrics[metric_action] == 'allowed', (
        f'with AWSGlueServiceRole attached, {metric_action} evaluated '
        f'{fixed_metrics[metric_action]!r}, expected allowed'
    )
    assert _attached(iam, fixed['name']) == ['AWSGlueServiceRole'], (
        f'the control role lists attached policies {_attached(iam, fixed["name"])!r}, expected exactly '
        f'AWSGlueServiceRole'
    )
    assert _inline(iam, fixed['name']) == [], (
        f'the control role lists inline policies {_inline(iam, fixed["name"])!r}; the prescribed fix is '
        f'a MANAGED attachment, so the two listings must stay separate'
    )

    # And the reason the two glue actions are on the WRONG role: the worker role is assumable by Glue
    # alone, so a caller-side action granted there can never be exercised by the launcher Lambda.
    trust = _document(iam.get_role(RoleName=starved['name'])['Role']['AssumeRolePolicyDocument'])
    principals = [statement['Principal'].get('Service') for statement in trust['Statement']]
    assert principals == ['glue.amazonaws.com'], (
        f'the worker role trusts {principals!r}; it is assumable by Glue alone, which is why '
        f'glue:CreateJob and glue:StartJobRun on it are unreachable and belong on the launcher'
    )


def _simulate(iam, source_arn: str, actions: list, *, resources: list | None) -> dict:
    """Evaluate `actions` for one principal, optionally scoped to `resources`.

    The scope is explicit rather than defaulted because the right answer differs per action family and
    both wrong answers are silent. With no `ResourceArns` every decision is taken against
    `EvalResourceName '*'`, which a resource-scoped grant never matches; with a resource of the wrong
    SERVICE the decision is meaningless, because IAM matches the action's service against the resource's.
    """
    kwargs = {'PolicySourceArn': source_arn, 'ActionNames': actions}
    if resources is not None:
        kwargs['ResourceArns'] = resources
    results = iam.simulate_principal_policy(**kwargs)
    return {r['EvalActionName']: r['EvalDecision'] for r in results['EvaluationResults']}


def _attached(iam, role: str) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    out: list = []
    if iam.can_paginate('list_attached_role_policies'):
        for page in iam.get_paginator('list_attached_role_policies').paginate(RoleName=role):
            out.extend(p['PolicyName'] for p in page['AttachedPolicies'])
    else:
        out = [p['PolicyName'] for p in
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


def _document(document) -> dict:
    """IAM returns the trust policy URL-encoded on some paths and already parsed on others."""
    import urllib.parse

    if isinstance(document, dict):
        return document
    return json.loads(urllib.parse.unquote(document))


def _role(ctx, iam, prefix: str) -> dict:
    name = ctx.unique_name(prefix)
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'glue.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    return {'name': name, 'arn': arn}


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
