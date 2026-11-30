"""refarch-batch-job-definition-by-name-arn-and-revision-agree."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-batch-job-definition-by-name-arn-and-revision-agree"
GROUP = 'environment-fidelity'
SERVICES = ['batch']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A bare name and a name+status filter resolve to every ACTIVE revision; an ARN and a
    `name:revision` string pin exactly one, and the ARN keeps resolving that revision, now
    INACTIVE, after it is deregistered."""
    batch = ctx.client('batch')
    iam = ctx.client('iam')

    exec_role = _execution_role(ctx, iam)
    name = ctx.unique_name('sim2real-refarch-batch-jd-')
    base = {
        'image': 'public.ecr.aws/amazonlinux/amazonlinux:2023',
        'executionRoleArn': exec_role,
        'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                 {'type': 'MEMORY', 'value': '512'}],
    }

    first = batch.register_job_definition(
        jobDefinitionName=name, type='container', platformCapabilities=['FARGATE'],
        containerProperties=dict(base), tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=first['jobDefinitionArn']))
    second_props = dict(base)
    second_props['resourceRequirements'] = [{'type': 'VCPU', 'value': '1'},
                                            {'type': 'MEMORY', 'value': '2048'}]
    second = batch.register_job_definition(
        jobDefinitionName=name, type='container', platformCapabilities=['FARGATE'],
        containerProperties=second_props, tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=second['jobDefinitionArn']))

    assert second['revision'] == 2, (
        f're-registering {name!r} produced revision {second["revision"]!r}, expected 2'
    )
    assert second['jobDefinitionArn'].endswith(':2'), (
        f'revision 2 has ARN {second["jobDefinitionArn"]!r}, which must end in the revision'
    )

    by_arn = _one(batch, jobDefinitions=[first['jobDefinitionArn']])
    by_pair = _one(batch, jobDefinitions=[f'{name}:1'])
    assert by_pair == by_arn, (
        f'the {name!r}:1 handle resolved a different document than the ARN handle: '
        f'{by_pair["jobDefinitionArn"]!r} vs {by_arn["jobDefinitionArn"]!r}'
    )
    assert by_arn['revision'] == 1, (
        f'the revision-1 ARN resolved revision {by_arn["revision"]!r} — an ARN that names a revision '
        f'must not follow the name to the newest one'
    )
    assert by_arn['containerProperties']['resourceRequirements'] == [
        {'value': '0.25', 'type': 'VCPU'}, {'value': '512', 'type': 'MEMORY'}], (
        f'revision 1 came back with resourceRequirements '
        f'{by_arn["containerProperties"]["resourceRequirements"]!r}; re-registering must not mutate '
        f'an earlier revision'
    )

    by_name = _all(batch, jobDefinitionName=name)
    assert sorted(jd['revision'] for jd in by_name) == [1, 2], (
        f'the bare name resolved revisions {sorted(jd["revision"] for jd in by_name)!r}, expected '
        f'both ACTIVE revisions [1, 2]'
    )
    filtered = _all(batch, jobDefinitionName=name, status='ACTIVE')
    assert sorted(jd['revision'] for jd in filtered) == [1, 2], (
        f'the ACTIVE-filtered lookup resolved {sorted(jd["revision"] for jd in filtered)!r}, expected '
        f'[1, 2] — both revisions are ACTIVE, so the filter must not narrow the answer'
    )

    # Deregistering revision 1 must move it out of the ACTIVE set while the ARN handle still resolves
    # it: the routes disagree here on purpose, and that disagreement is the documented semantics.
    batch.deregister_job_definition(jobDefinition=first['jobDefinitionArn'])
    remaining = _poll(lambda: sorted(jd['revision'] for jd in
                                     _all(batch, jobDefinitionName=name, status='ACTIVE')),
                      lambda revs: revs == [2], timeout_s=60.0, interval_s=3.0,
                      description=f'{name!r} lists only revision 2 as ACTIVE')
    assert remaining == [2], (
        f'after deregistering revision 1 the ACTIVE set is {remaining!r}, expected [2]'
    )
    still = _one(batch, jobDefinitions=[first['jobDefinitionArn']])
    assert still['status'] == 'INACTIVE', (
        f'the deregistered revision reports status {still["status"]!r}, expected INACTIVE — the ARN '
        f'handle must keep resolving it, because an operator reading a stale ARN needs to be told it '
        f'is inactive rather than that it never existed'
    )


def _all(batch, **kwargs) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    out: list = []
    if batch.can_paginate('describe_job_definitions'):
        for page in batch.get_paginator('describe_job_definitions').paginate(**kwargs):
            out.extend(page['jobDefinitions'])
    else:
        out = batch.describe_job_definitions(**kwargs)['jobDefinitions']
    return out


def _one(batch, **kwargs) -> dict:
    found = _all(batch, **kwargs)
    assert len(found) == 1, (
        f'describe_job_definitions({kwargs!r}) returned {len(found)} entries, expected exactly 1'
    )
    return found[0]


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name('sim2real-refarch-batch-exec-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'ecs-tasks.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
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
