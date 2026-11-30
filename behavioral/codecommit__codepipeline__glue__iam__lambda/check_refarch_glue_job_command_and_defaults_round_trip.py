"""refarch-glue-job-command-and-defaults-round-trip."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "refarch-glue-job-command-and-defaults-round-trip"
GROUP = 'environment-fidelity'
SERVICES = ['glue', 'iam']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """CreateJob's stored document keeps the sent values verbatim, applies Glue's documented
    defaults (Timeout, MaxRetries, nested Command.PythonVersion, JobRunQueuingEnabled), and
    leaves every undeclared field absent rather than an invented empty value.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_Job.html
    """
    glue = ctx.client('glue')
    iam = ctx.client('iam')

    role = _glue_role(ctx, iam)
    name = ctx.unique_name('sim2real-refarch-glue-job-')
    script = f's3://{ctx.unique_name("sim2real-refarch-glue-artifacts-")}/etl.py'

    created = _create_with_retry(
        glue, Name=name, Role=role,
        Command={'Name': 'glueetl', 'ScriptLocation': script},
        GlueVersion='4.0', NumberOfWorkers=2, WorkerType='G.1X',
        Tags={'sim2real': CHECK})
    ctx.on_cleanup(lambda: glue.delete_job(JobName=name))
    assert created['Name'] == name, (
        f'CreateJob echoed Name {created["Name"]!r}, expected {name!r} — the launcher reads this back '
        f'and passes it straight to StartJobRun'
    )

    job = glue.get_job(JobName=name)['Job']

    # 1. The values that were sent survive verbatim.
    assert job['Command']['Name'] == 'glueetl', (
        f'Command.Name came back {job["Command"]["Name"]!r}, expected glueetl'
    )
    assert job['Command']['ScriptLocation'] == script, (
        f'Command.ScriptLocation came back {job["Command"]["ScriptLocation"]!r}, expected {script!r} — '
        f'this is the S3 URI the launcher wrote the artifact to, and rewriting it points the job at a '
        f'different script'
    )
    assert job['Role'] == role, f'Role came back {job["Role"]!r}, expected {role!r}'
    assert job['GlueVersion'] == '4.0', (
        f'GlueVersion came back {job["GlueVersion"]!r}, expected the string "4.0" — not the float 4.0'
    )
    assert job['WorkerType'] == 'G.1X', f'WorkerType came back {job["WorkerType"]!r}, expected G.1X'
    assert job['NumberOfWorkers'] == 2, (
        f'NumberOfWorkers came back {job["NumberOfWorkers"]!r}, expected 2'
    )

    # 2. The defaults are APPLIED: present, with the documented value.
    assert job['Command'].get('PythonVersion') == '3', (
        f'Command.PythonVersion came back {job["Command"].get("PythonVersion")!r}, expected "3". No '
        f'PythonVersion was sent, so Glue must add it INSIDE the structure the caller supplied — an '
        f'emulator that echoes Command through verbatim omits it'
    )
    assert job['MaxRetries'] == 0, (
        f'MaxRetries came back {job["MaxRetries"]!r}, expected the applied default 0 — absent is not '
        f'the same answer as zero for an operator asking whether a failed run will be retried'
    )
    assert job['Timeout'] == 2880, (
        f'Timeout came back {job["Timeout"]!r}, expected the applied default of 2880 minutes'
    )
    assert job['ExecutionProperty'] == {'MaxConcurrentRuns': 1}, (
        f'ExecutionProperty came back {job["ExecutionProperty"]!r}, expected the applied default '
        f'{{"MaxConcurrentRuns": 1}} — a nested default, not a scalar one'
    )
    assert job['JobMode'] == 'SCRIPT', (
        f'JobMode came back {job["JobMode"]!r}, expected the applied default SCRIPT'
    )
    assert job['JobRunQueuingEnabled'] is False, (
        f'JobRunQueuingEnabled came back {job["JobRunQueuingEnabled"]!r}, expected the applied '
        f'default False — present and false, not absent'
    )
    assert job['MaxCapacity'] == 2.0 and job['AllocatedCapacity'] == 2, (
        f'MaxCapacity/AllocatedCapacity came back {job["MaxCapacity"]!r}/'
        f'{job["AllocatedCapacity"]!r}; both are DERIVED from NumberOfWorkers=2 with WorkerType '
        f'G.1X and neither was sent — and they differ in type, float against int'
    )
    assert 'CreatedOn' in job and 'LastModifiedOn' in job, (
        f'the job omits CreatedOn or LastModifiedOn: {sorted(job)!r}'
    )

    # 3. The omissions stay omissions.
    for absent in ('DefaultArguments', 'Description', 'Connections', 'SecurityConfiguration',
                   'NonOverridableArguments'):
        assert absent not in job, (
            f'the job carries {absent!r}={job.get(absent)!r} although none was sent. An empty '
            f'DefaultArguments map is not the same document as no map: it reads as "arguments were '
            f'configured and are empty", and the launcher only sets that key conditionally'
        )

    # The name is global, so the listing must find exactly this one and no sibling.
    names = _job_names(glue)
    assert names.count(name) == 1, (
        f'the paginated job listing contains {name!r} {names.count(name)} times across {len(names)} '
        f'jobs, expected exactly once — a Glue job name is unique per account and region'
    )


def _create_with_retry(glue, **kwargs) -> dict:
    """CreateJob validates that Glue can assume the role, and a fresh role is not immediately
    assumable. No API reports when it becomes so, so the bounded retry is what makes this correct."""
    import time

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


def _job_names(glue) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    out: list = []
    if glue.can_paginate('get_jobs'):
        for page in glue.get_paginator('get_jobs').paginate():
            out.extend(j['Name'] for j in page['Jobs'])
    else:
        out = [j['Name'] for j in glue.get_jobs()['Jobs']]
    return out


def _glue_role(ctx, iam) -> str:
    """The GlueRole: a Glue trust policy and one inline policy, no managed policy."""
    name = ctx.unique_name('sim2real-refarch-glue-worker-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'glue.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{'Key': 'sim2real', 'Value': 'true'}])['Role']['Arn']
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
