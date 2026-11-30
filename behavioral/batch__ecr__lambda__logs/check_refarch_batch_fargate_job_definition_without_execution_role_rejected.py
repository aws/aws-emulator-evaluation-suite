"""refarch-batch-fargate-job-definition-without-execution-role-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-batch-fargate-job-definition-without-execution-role-rejected"
GROUP = 'rejection'
SERVICES = ['batch']


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """Batch rejects a Fargate job definition with no executionRoleArn (optional in the model,
    required for Fargate) and registers nothing; the same definition with the role succeeds.
    """
    batch = ctx.client('batch')
    iam = ctx.client('iam')

    image = 'public.ecr.aws/amazonlinux/amazonlinux:2023'
    reqs = [{'type': 'VCPU', 'value': '0.25'}, {'type': 'MEMORY', 'value': '512'}]
    bad_name = ctx.unique_name('sim2real-refarch-batch-jd-noexec-')

    code, message, request_id = _error(lambda: batch.register_job_definition(
        jobDefinitionName=bad_name, type='container', platformCapabilities=['FARGATE'],
        containerProperties={'image': image, 'resourceRequirements': reqs}))
    # The message carries the request's own id, read from the same response's metadata.
    expected = ('Error executing request, Exception : executionRoleArn is required for Fargate '
                f'jobs., RequestId: {request_id}')
    assert (code, message) == ('ClientException', expected), (
        f'registering a Fargate job definition with no executionRoleArn raised {code!r}: '
        f'{message!r}, expected ClientException {expected!r}'
    )

    # The effect is absent: nothing was registered under that name.
    assert _revisions(batch, bad_name) == [], (
        f'{bad_name!r} has revisions {_revisions(batch, bad_name)!r} after a rejected registration — '
        f'a rejected RegisterJobDefinition must not store a revision'
    )

    # Positive control: the same registration, plus the one field that was missing.
    exec_role = _execution_role(ctx, iam)
    good_name = ctx.unique_name('sim2real-refarch-batch-jd-exec-')
    reg = batch.register_job_definition(
        jobDefinitionName=good_name, type='container', platformCapabilities=['FARGATE'],
        containerProperties={'image': image, 'resourceRequirements': reqs,
                             'executionRoleArn': exec_role})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))
    assert _revisions(batch, good_name) == [1], (
        f'the control registration produced revisions {_revisions(batch, good_name)!r}, expected [1]'
    )
    stored = batch.describe_job_definitions(
        jobDefinitions=[reg['jobDefinitionArn']])['jobDefinitions'][0]
    assert stored['containerProperties']['executionRoleArn'] == exec_role, (
        f'the control stored executionRoleArn {stored["containerProperties"].get("executionRoleArn")!r}, '
        f'expected {exec_role!r}'
    )


def _revisions(batch, name: str) -> list:
    """PAGINATED: every ACTIVE revision of one job-definition name."""
    out = []
    if batch.can_paginate('describe_job_definitions'):
        for page in batch.get_paginator('describe_job_definitions').paginate(
                jobDefinitionName=name, status='ACTIVE'):
            out.extend(jd['revision'] for jd in page['jobDefinitions'])
    else:
        out = [jd['revision'] for jd in batch.describe_job_definitions(
            jobDefinitionName=name, status='ACTIVE')['jobDefinitions']]
    return sorted(out)


def _error(fn) -> tuple:
    """(code, message, request id) of the error fn() raises. RAISES when the call unexpectedly
    succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return (exc.response['Error']['Code'], exc.response['Error'].get('Message', ''),
                exc.response['ResponseMetadata'].get('RequestId'))
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name('sim2real-refarch-batch-exec-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'ecs-tasks.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))['Role']['Arn']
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
