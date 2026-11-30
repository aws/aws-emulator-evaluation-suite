"""refarch-batch-fargate-job-definition-with-ec2-vcpus-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-batch-fargate-job-definition-with-ec2-vcpus-rejected"
GROUP = 'rejection'
SERVICES = ['batch']


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """Batch rejects the EC2 `vcpus`/`memory` spelling on a Fargate job definition.

    Which scalar-vs-`resourceRequirements` spelling is legal depends on `platformCapabilities`, a
    cross-field rule only the service enforces.
    """
    batch = ctx.client('batch')
    iam = ctx.client('iam')

    image = 'public.ecr.aws/amazonlinux/amazonlinux:2023'
    exec_role = _execution_role(ctx, iam)
    bad_name = ctx.unique_name('sim2real-refarch-batch-jd-legacy-')

    code, message, request_id = _error(lambda: batch.register_job_definition(
        jobDefinitionName=bad_name, type='container', platformCapabilities=['FARGATE'],
        containerProperties={'image': image, 'vcpus': 1, 'memory': 512,
                             'executionRoleArn': exec_role}))
    expected = ('Error executing request, Exception : vcpus is not applicable for Fargate. Use '
                f'resource requirements instead., RequestId: {request_id}')
    assert (code, message) == ('ClientException', expected), (
        f'registering a Fargate job definition with the EC2 vcpus/memory spelling raised {code!r}: '
        f'{message!r}, expected ClientException {expected!r}'
    )
    assert _revisions(batch, bad_name) == [], (
        f'{bad_name!r} has revisions {_revisions(batch, bad_name)!r} after a rejected registration'
    )

    # Positive control: the same registration with resourceRequirements instead of the scalar pair.
    good_name = ctx.unique_name('sim2real-refarch-batch-jd-reqs-')
    reg = batch.register_job_definition(
        jobDefinitionName=good_name, type='container', platformCapabilities=['FARGATE'],
        containerProperties={'image': image, 'executionRoleArn': exec_role,
                             'resourceRequirements': [{'type': 'VCPU', 'value': '1'},
                                                      {'type': 'MEMORY', 'value': '2048'}]})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))
    props = batch.describe_job_definitions(
        jobDefinitions=[reg['jobDefinitionArn']])['jobDefinitions'][0]['containerProperties']
    assert props['resourceRequirements'] == [{'value': '1', 'type': 'VCPU'},
                                             {'value': '2048', 'type': 'MEMORY'}], (
        f'the control stored resourceRequirements {props["resourceRequirements"]!r}, expected the '
        f'1 vCPU / 2048 MiB pair as sent'
    )
    assert 'vcpus' not in props, (
        f'the control acquired a vcpus key ({props.get("vcpus")!r}); a Fargate job definition must '
        f'not gain the EC2 spelling it just rejected'
    )


def _revisions(batch, name: str) -> list:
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
