"""refarch-batch-job-definition-omits-awslogs-group-override."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-job-definition-omits-awslogs-group-override"
GROUP = 'environment-fidelity'
SERVICES = ['batch']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A new revision under an existing job definition name never rewrites an earlier revision: the
    first revision's omitted logConfiguration stays omitted, by its own ARN and in a name-scoped
    describe, after a second revision of the same name adds the awslogs-group override.
    """
    batch = ctx.client('batch')
    iam = ctx.client('iam')
    logs = ctx.client('logs')

    exec_role = _execution_role(ctx, iam)
    group = ctx.unique_name('/aws/batch/sim2real-refarch-batch-declared-')
    logs.create_log_group(logGroupName=group, tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))

    base = {
        'image': 'public.ecr.aws/amazonlinux/amazonlinux:2023',
        'executionRoleArn': exec_role,
        'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                 {'type': 'MEMORY', 'value': '512'}],
    }
    name = ctx.unique_name('sim2real-refarch-batch-jd-')

    silent = _register(ctx, batch, name, dict(base))
    silent_props = _describe(batch, silent)['containerProperties']
    assert 'logConfiguration' not in silent_props, (
        f'containerProperties carries logConfiguration={silent_props.get("logConfiguration")!r} for a '
        f'registration that set none'
    )

    routed_props = dict(base)
    routed_props['logConfiguration'] = {
        'logDriver': 'awslogs',
        'options': {'awslogs-group': group, 'awslogs-region': ctx.region,
                    'awslogs-stream-prefix': 'sim2real'},
    }
    routed = _register(ctx, batch, name, routed_props)
    assert routed != silent, (
        f'registering {name!r} a second time returned the same ARN {routed!r} as the first — '
        f'expected a new revision'
    )

    # The barrier: re-reading revision 1 by its OWN pinned ARN, after revision 2 of the SAME name
    # added the override, must still omit logConfiguration — a later revision must not retroactively
    # rewrite an earlier one.
    silent_again = _describe(batch, silent)['containerProperties']
    assert 'logConfiguration' not in silent_again, (
        f'revision 1 of {name!r} now carries logConfiguration='
        f'{silent_again.get("logConfiguration")!r} after revision 2 of the same name set one — a '
        f'later revision must not rewrite an earlier one'
    )

    got = _describe(batch, routed)['containerProperties']
    assert 'logConfiguration' in got, (
        f'revision 2 of {name!r} set logConfiguration and DescribeJobDefinitions returned none: '
        f'{sorted(got)!r}'
    )
    assert got['logConfiguration']['logDriver'] == 'awslogs', (
        f'revision 2 stored logDriver {got["logConfiguration"]["logDriver"]!r}, expected awslogs'
    )
    assert got['logConfiguration']['options'].get('awslogs-group') == group, (
        f'revision 2 stored awslogs-group {got["logConfiguration"]["options"].get("awslogs-group")!r}, '
        f'expected {group!r}'
    )

    # A name-scoped describe (no revision pinned) must surface BOTH revisions independently, not just
    # the one most recently registered.
    by_name = _pages(batch, name)
    revisions = sorted(d['revision'] for d in by_name)
    assert revisions == [1, 2], (
        f'describe_job_definitions(jobDefinitionName={name!r}) returned revisions {revisions!r}, '
        f'expected [1, 2] — a name-scoped query must not hide the earlier revision'
    )
    by_revision = {d['revision']: d for d in by_name}
    assert 'logConfiguration' not in by_revision[1]['containerProperties'], (
        f'the name-scoped describe reports logConfiguration='
        f'{by_revision[1]["containerProperties"].get("logConfiguration")!r} for revision 1, expected '
        f'it absent'
    )
    assert by_revision[2]['containerProperties']['logConfiguration']['options'].get(
        'awslogs-group') == group, (
        f'the name-scoped describe reports awslogs-group '
        f'{by_revision[2]["containerProperties"]["logConfiguration"]["options"].get("awslogs-group")!r} '
        f'for revision 2, expected {group!r}'
    )


def _register(ctx, batch, name: str, props: dict) -> str:
    reg = batch.register_job_definition(
        jobDefinitionName=name, type='container', platformCapabilities=['FARGATE'],
        containerProperties=props, tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))
    return reg['jobDefinitionArn']


def _describe(batch, arn: str) -> dict:
    found = _pages(batch, arn=arn)
    assert len(found) == 1, f'describe_job_definitions returned {len(found)} entries for {arn!r}, expected 1'
    return found[0]


def _pages(batch, name: str = None, arn: str = None) -> list:
    kwargs = {'jobDefinitions': [arn]} if arn else {'jobDefinitionName': name}
    if batch.can_paginate('describe_job_definitions'):
        found = []
        for page in batch.get_paginator('describe_job_definitions').paginate(**kwargs):
            found.extend(page['jobDefinitions'])
        return found
    return batch.describe_job_definitions(**kwargs)['jobDefinitions']


def _reap_log_group(logs, group: str) -> None:
    """A bounded reap LOOP, not one delete.

    A log stream buffered by work that already finished can flush AFTER a delete and recreate the
    group, so one delete_log_group is one round of a teardown rather than the teardown.
    """
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                raise
        time.sleep(2)
        back = logs.describe_log_groups(logGroupNamePrefix=group)['logGroups']
        if not any(g['logGroupName'] == group for g in back):
            return
    raise AssertionError(f'log group {group} kept reappearing after 6 delete rounds')


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name('sim2real-refarch-batch-exec-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'ecs-tasks.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    policy = 'arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy'
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy))
    # IAM exposes no API that says a fresh role is usable by another service; poll the one condition
    # it does expose, the attachment reading back, under a bounded deadline.
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else min(60.0, left))
    while True:
        attached = iam.list_attached_role_policies(RoleName=name)['AttachedPolicies']
        if any(p['PolicyArn'] == policy for p in attached):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f'{policy} never read back as attached to role {name}')
        time.sleep(2)
    return arn


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
