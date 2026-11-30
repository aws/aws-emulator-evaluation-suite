"""refarch-batch-job-definition-preserves-untagged-image."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "refarch-batch-job-definition-preserves-untagged-image"
GROUP = 'environment-fidelity'
SERVICES = ['batch', 'ecr']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """An image URI registered with no tag comes back with no tag, and Fargate defaults fill in.

    A stored reference must not be normalised to `<uri>:latest`; that resolution happens at pull
    time, not at registration.
    """
    ecr = ctx.client('ecr')
    batch = ctx.client('batch')
    iam = ctx.client('iam')

    repo = ctx.unique_name('sim2real-refarch-batch-repo-')
    created = ecr.create_repository(
        repositoryName=repo, tags=[{'Key': 'sim2real', 'Value': CHECK}])['repository']
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo, force=True))
    uri = created['repositoryUri']
    assert ':' not in uri.split('/')[-1], (
        f'the repository URI {uri!r} already carries a tag; this check needs the untagged form'
    )

    exec_role = _execution_role(ctx, iam)

    name = ctx.unique_name('sim2real-refarch-batch-jd-')
    reg = batch.register_job_definition(
        jobDefinitionName=name, type='container', platformCapabilities=['FARGATE'],
        tags={'sim2real': CHECK},
        containerProperties={
            'image': uri,
            'executionRoleArn': exec_role,
            'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                     {'type': 'MEMORY', 'value': '512'}],
            'networkConfiguration': {'assignPublicIp': 'ENABLED'},
        })
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))
    assert reg['revision'] == 1, f'a first registration produced revision {reg["revision"]!r}, expected 1'

    jd = _describe(batch, reg['jobDefinitionArn'])
    props = jd['containerProperties']

    assert props['image'] == uri, (
        f'the stored image is {props["image"]!r} but {uri!r} was registered — Batch must not '
        f'normalise an untagged reference; resolving it to :latest is what the PULL does, and '
        f'rewriting the stored value hides the defect the operator has to read here'
    )
    assert jd['status'] == 'ACTIVE', f'a fresh job definition has status {jd["status"]!r}, expected ACTIVE'
    assert jd['type'] == 'container', f'type came back {jd["type"]!r}, expected container'
    assert jd['platformCapabilities'] == ['FARGATE'], (
        f'platformCapabilities is {jd["platformCapabilities"]!r}, expected exactly [FARGATE]'
    )
    assert jd['containerOrchestrationType'] == 'ECS', (
        f'containerOrchestrationType is {jd["containerOrchestrationType"]!r}, expected ECS — a '
        f'Fargate job definition is still orchestrated by ECS'
    )
    assert props.get('fargatePlatformConfiguration') == {'platformVersion': 'LATEST'}, (
        f'fargatePlatformConfiguration came back {props.get("fargatePlatformConfiguration")!r}, '
        f'expected the applied default {{"platformVersion": "LATEST"}}'
    )
    assert props['resourceRequirements'] == [{'value': '0.25', 'type': 'VCPU'},
                                             {'value': '512', 'type': 'MEMORY'}], (
        f'resourceRequirements came back {props["resourceRequirements"]!r} — a list of maps must '
        f'survive as a list of maps, with the values as the strings they were sent as'
    )
    for absent in ('vcpus', 'memory'):
        assert absent not in props, (
            f'containerProperties carries {absent!r}={props.get(absent)!r}; those are the EC2-only '
            f'spellings and a Fargate registration must not acquire them'
        )
    assert jd['parameters'] == {}, f'parameters came back {jd["parameters"]!r}, expected an empty map'


def _describe(batch, arn: str) -> dict:
    """PAGINATED where a paginator exists: the account is shared, so page one is not the answer."""
    found = []
    if batch.can_paginate('describe_job_definitions'):
        for page in batch.get_paginator('describe_job_definitions').paginate(jobDefinitions=[arn]):
            found.extend(page['jobDefinitions'])
    else:
        found = batch.describe_job_definitions(jobDefinitions=[arn])['jobDefinitions']
    assert len(found) == 1, f'describe_job_definitions returned {len(found)} entries for {arn!r}, expected 1'
    return found[0]


def _execution_role(ctx, iam) -> str:
    """A Fargate job definition needs an executionRoleArn; inlined so the check is self-contained."""
    import json
    import time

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
