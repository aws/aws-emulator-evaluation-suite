"""refarch-glue-create-job-duplicate-name-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "refarch-glue-create-job-duplicate-name-rejected"
GROUP = 'rejection'
SERVICES = ['glue', 'iam']


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """A second CreateJob under one name is rejected IdempotentParameterMismatchException, not
    AlreadyExistsException, when only the Role differs from the first create: Glue's idempotency
    check covers the whole job definition, and the rejected attempt leaves the original role untouched."""
    glue = ctx.client('glue')
    iam = ctx.client('iam')

    role_a = _glue_role(ctx, iam, 'a')
    role_b = _glue_role(ctx, iam, 'b')
    name = ctx.unique_name('sim2real-refarch-glue-job-')
    script = f's3://{ctx.unique_name("sim2real-refarch-glue-")}/etl.py'

    _create_with_retry(glue, Name=name, Role=role_a,
                       Command={'Name': 'glueetl', 'ScriptLocation': script},
                       GlueVersion='4.0', NumberOfWorkers=2, WorkerType='G.1X',
                       Tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))

    # Positive control first: the identical body, under a name that is free, proves role_b is
    # itself usable — and warms its AssumeRole propagation, so the mismatch attempt below cannot
    # be confused with the unrelated "role not yet assumable" error.
    free = ctx.unique_name('sim2real-refarch-glue-job-')
    _create_with_retry(glue, Name=free, Role=role_b,
                       Command={'Name': 'glueetl', 'ScriptLocation': script},
                       GlueVersion='4.0', NumberOfWorkers=2, WorkerType='G.1X',
                       Tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: glue.delete_job(JobName=free))
    control = glue.get_job(JobName=free)['Job']
    assert control['Role'] == role_b, (
        f'the control job stored role {control["Role"]!r}, expected {role_b!r} — the control proves '
        f'role_b was itself usable, so the rejection below is attributable to the name collision and '
        f'to nothing else'
    )

    code, message = _error(lambda: glue.create_job(
        Name=name, Role=role_b,
        Command={'Name': 'glueetl', 'ScriptLocation': script},
        GlueVersion='4.0', NumberOfWorkers=2, WorkerType='G.1X'))
    expected = ('IdempotentParameterMismatchException',
                'Job already submitted with different configuration.')
    assert (code, message) == expected, (
        f'a second CreateJob under {name!r} with only the Role changed raised {(code, message)!r}, '
        f'expected {expected!r}. AlreadyExistsException is the code the operation also declares and '
        f'is NOT what real AWS returns here, and the two imply different retry semantics for a '
        f'caller that recreates its execution role between runs'
    )

    # The effect is absent: the rejected create did not overwrite the stored role or script.
    stored = glue.get_job(JobName=name)['Job']
    assert stored['Role'] == role_a, (
        f'after the rejected create the job points at role {stored["Role"]!r}, expected the '
        f'original {role_a!r} — a rejected CreateJob must not partially apply'
    )
    assert stored['Command']['ScriptLocation'] == script, (
        f'after the rejected create the job points at {stored["Command"]["ScriptLocation"]!r}, '
        f'expected the original {script!r} — a rejected CreateJob must not partially apply'
    )
    assert _job_names(glue).count(name) == 1, (
        f'{name!r} appears {_job_names(glue).count(name)} times in the paginated listing after a '
        f'rejected duplicate create, expected once'
    )


def _job_names(glue) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    out: list = []
    if glue.can_paginate('get_jobs'):
        for page in glue.get_paginator('get_jobs').paginate():
            out.extend(j['Name'] for j in page['Jobs'])
    else:
        out = [j['Name'] for j in glue.get_jobs()['Jobs']]
    return out


def _error(fn) -> tuple:
    """The (code, message) fn() raises. RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message')
    raise AssertionError(f'the call SUCCEEDED and returned {result!r}; real AWS rejects it')


def _create_with_retry(glue, **kwargs) -> dict:
    """CreateJob validates that Glue can assume the role, and a fresh role is not immediately
    assumable. No API reports when it becomes so, so the bounded retry is what makes this correct."""
    from botocore.exceptions import ClientError

    last = None
    deadline = time.monotonic() + 120.0
    while time.monotonic() < deadline:
        try:
            return glue.create_job(**kwargs)
        except ClientError as exc:
            last = exc
            if exc.response['Error']['Code'] not in ('InvalidInputException',
                                                     'AccessDeniedException'):
                raise
            time.sleep(2)
    raise AssertionError(f'CreateJob never succeeded; the role stayed unassumable: {last}')


def _glue_role(ctx, iam, suffix: str) -> str:
    name = ctx.unique_name(f'sim2real-refarch-glue-worker-{suffix}-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'glue.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    iam.put_role_policy(RoleName=name, PolicyName='worker', PolicyDocument=json.dumps(
        {'Version': '2012-10-17', 'Statement': [{
            'Effect': 'Allow', 'Action': ['glue:CreateJob', 'glue:StartJobRun'],
            'Resource': '*'}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName='worker'))
    # IAM propagation exposes no pollable condition; the bounded retry in _create_with_retry is the poll.
    return arn


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
