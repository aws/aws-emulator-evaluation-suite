"""refarch-batch-lambda-invoke-returns-200-for-unrunnable-job."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-lambda-invoke-returns-200-for-unrunnable-job"
GROUP = 'e2e'
SERVICES = ['batch', 'ecr', 'lambda']

#: Fargate placement and the image-pull retries dominate the wait before the job reaches a terminal
#: state.
_INVOKE_DEADLINE_S = 420


@tags('axis:happy-path', 'cap:c3', 'concern:data-plane', 'concern:e2e', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """The wrapper Lambda returns 200 with a jobId for a job that can never run.

    A 200 with no FunctionError and a parseable jobId is compatible with a job that never starts and
    ends FAILED.
    """
    batch = ctx.client('batch')
    ecr = ctx.client('ecr')
    iam = ctx.client('iam')
    lam = ctx.client('lambda')

    # _fargate_queue runs first so its teardowns run last (LIFO): the repository and role cleanups
    # registered below then never wait behind the compute environment's slow teardown.
    est = _fargate_queue(ctx)
    repo = ctx.unique_name('sim2real-refarch-batch-repo-')
    uri = ecr.create_repository(repositoryName=repo)['repository']['repositoryUri']
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo, force=True))
    exec_role = _execution_role(ctx, iam)
    reg = batch.register_job_definition(
        jobDefinitionName=ctx.unique_name('sim2real-refarch-batch-jd-'), type='container',
        platformCapabilities=['FARGATE'],
        containerProperties={'image': uri, 'executionRoleArn': exec_role,
                             'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                                      {'type': 'MEMORY', 'value': '512'}],
                             'networkConfiguration': {'assignPublicIp': 'ENABLED'}})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))

    fn = _submit_function(ctx, iam, lam, est['jq_arn'], reg['jobDefinitionArn'])

    response = lam.invoke(FunctionName=fn, InvocationType='RequestResponse')
    assert response['StatusCode'] == 200, (
        f'Invoke returned StatusCode {response["StatusCode"]!r}, expected 200'
    )
    assert 'FunctionError' not in response, (
        f'Invoke reported FunctionError={response["FunctionError"]!r}; the wrapper never inspects the '
        f'job, so an unrunnable job cannot surface as a handler error — and if it does, the operator '
        f'would have known from the 200 alone'
    )
    payload = json.loads(response['Payload'].read())
    assert payload['statusCode'] == 200, (
        f'the handler returned statusCode {payload.get("statusCode")!r}, expected 200'
    )
    body = json.loads(payload['body'])
    job_id = body.get('jobId')
    assert job_id, f'the handler body {body!r} carries no jobId'
    _terminate(ctx, batch, job_id)

    # The far end: the job that jobId names has no execution record at all.
    jobs = batch.describe_jobs(jobs=[job_id])['jobs']
    assert len(jobs) == 1, (
        f'DescribeJobs returned {len(jobs)} jobs for the id the Lambda reported — a jobId in a 200 '
        f'body must name a job the control plane actually accepted'
    )
    assert jobs[0]['jobQueue'] == est['jq_arn'], (
        f'the reported job sits on queue {jobs[0]["jobQueue"]!r}, expected the queue in the '
        f'function\'s JOB_QUEUE environment variable, {est["jq_arn"]!r}'
    )

    final = _poll(lambda: batch.describe_jobs(jobs=[job_id])['jobs'][0],
                  lambda j: j['status'] in ('SUCCEEDED', 'FAILED'),
                  timeout_s=float(_INVOKE_DEADLINE_S), interval_s=10.0,
                  description=f'job {job_id} reported by the Lambda reached a terminal state')
    assert final['status'] == 'FAILED', (
        f'the job the successful invocation reported reached {final["status"]!r}; the whole point of '
        f'the finding is that a 200 with a jobId is compatible with FAILED'
    )


def _submit_function(ctx, iam, lam, queue: str, definition: str) -> str:
    """The submit handler, behind a role that may submit to Batch."""
    handler = (
        'import boto3\n'
        'import json\n'
        'import os\n'
        '\n'
        '\n'
        'def handler(event, context):\n'
        '    batch = boto3.client("batch")\n'
        '    job_queue = os.environ["JOB_QUEUE"]\n'
        '    job_definition = os.environ["JOB_DEFINITION"]\n'
        '    response = batch.submit_job(\n'
        '        jobName="sim2real-refarch-batch-wrapper-job",\n'
        '        jobQueue=job_queue,\n'
        '        jobDefinition=job_definition,\n'
        '        parameters={\n'
        '            "size": "600000000",\n'
        '            "threads": "2",\n'
        '            "benchmark-type": "simple",\n'
        '            "matrix-size": "1200",\n'
        '        },\n'
        '    )\n'
        '    return {"statusCode": 200, "body": json.dumps({"jobId": response["jobId"]})}\n'
    )
    role_name = ctx.unique_name('sim2real-refarch-batch-fnrole-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'lambda.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    role = iam.create_role(RoleName=role_name,
                           AssumeRolePolicyDocument=json.dumps(trust))['Role']
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    basic = 'arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole'
    iam.attach_role_policy(RoleName=role_name, PolicyArn=basic)
    ctx.on_cleanup(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=basic))
    iam.put_role_policy(RoleName=role_name, PolicyName='submit', PolicyDocument=json.dumps(
        {'Version': '2012-10-17', 'Statement': [{
            'Effect': 'Allow', 'Action': 'batch:SubmitJob', 'Resource': [queue, definition]}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName='submit'))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as archive:
        archive.writestr('index.py', handler)
    name = ctx.unique_name('sim2real-refarch-batch-fn-')

    # A fresh role is not immediately assumable by Lambda and no API reports when it becomes so, so
    # the bounded retry is what makes this correct. CloudFormation hides the same wait; a carve
    # inherits none of it.
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else min(120.0, left))
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime='python3.12', Role=role['Arn'],
                Handler='index.handler', Timeout=60, Code={'ZipFile': buf.getvalue()},
                Environment={'Variables': {'JOB_QUEUE': queue, 'JOB_DEFINITION': definition}})
            break
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'InvalidParameterValueException':
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f'{name!r} never became creatable: the role stayed unassumable') from exc
        time.sleep(2)
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=name))
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client('logs'), f'/aws/lambda/{name}'))

    # Invoke on a Pending function raises ResourceConflictException, so the state is a real barrier.
    state = _poll(lambda: lam.get_function_configuration(FunctionName=name),
                  lambda c: c['State'] in ('Active', 'Failed'), timeout_s=180.0, interval_s=3.0,
                  description=f'function {name} left Pending')
    assert state['State'] == 'Active', (
        f'function {name!r} settled in State {state["State"]!r} ({state.get("StateReason")!r}), '
        f'not Active'
    )
    assert state['Environment']['Variables'] == {'JOB_QUEUE': queue,
                                                 'JOB_DEFINITION': definition}, (
        f'the function stored environment {state["Environment"]["Variables"]!r}, expected exactly '
        f'JOB_QUEUE and JOB_DEFINITION as sent'
    )
    return name


def _reap_log_group(logs, group: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group `group` until `reads` consecutive reads find it absent.

    delete_function does not remove /aws/lambda/<fn>, and a stream buffered by an invocation that
    already returned can flush AFTER the delete and recreate the group, so one delete is one round,
    not a teardown. Raises if it is still coming back when the budget runs out.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=group)['logGroups']
        if any(g['logGroupName'] == group for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f'log group {group} still present after {budget_s}s of deletes')
            time.sleep(interval_s)


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f'{description} not met within {timeout_s}s. Last result: {last!r}')


def _fargate_queue(ctx) -> dict:
    """A Fargate compute environment plus an enabled job queue, torn down in dependency order.

    Fargate rather than EC2: a MANAGED EC2 compute environment makes Batch create an ECS cluster, an
    Auto Scaling group and a launch template that Batch owns, so no check can remove them. A Fargate
    compute environment holds no capacity at rest and its teardown is bounded.
    """
    batch = ctx.client('batch')
    net = ctx.network()

    ce_name = ctx.unique_name('sim2real-refarch-batch-ce-')
    jq_name = ctx.unique_name('sim2real-refarch-batch-jq-')
    state = {'ce': None, 'jq': None}

    def _drop_ce() -> None:
        """DISABLE, then delete.

        Measured: DeleteComputeEnvironment on an ENABLED environment raises ClientException with
        "Cannot delete an enabled compute environment, set the state to DISABLED first" and retrying
        the delete never converges, because nothing about waiting makes an ENABLED environment
        deletable. The disable is not an optimisation, it is the precondition — and the environment
        must reach status VALID again afterwards before the delete is accepted.
        """
        if state['ce'] is None:
            return
        batch.update_compute_environment(computeEnvironment=state['ce'], state='DISABLED')
        for _ in range(48):
            current = batch.describe_compute_environments(
                computeEnvironments=[state['ce']])['computeEnvironments']
            if not current:
                state['ce'] = None
                return
            if current[0]['state'] == 'DISABLED' and current[0]['status'] == 'VALID':
                try:
                    batch.delete_compute_environment(computeEnvironment=state['ce'])
                except ClientError as exc:
                    if exc.response['Error']['Code'] != 'ClientException':
                        raise
                    time.sleep(5)
                    continue
                state['ce'] = None
                return
            time.sleep(5)
        raise AssertionError(f'compute environment {ce_name} would not delete within the budget')

    def _drop_jq() -> None:
        if state['jq'] is None:
            return
        for _ in range(12):
            try:
                batch.delete_job_queue(jobQueue=state['jq'])
                break
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'ClientException':
                    raise
                time.sleep(10)
        else:
            raise AssertionError(f'job queue {jq_name} never accepted delete within the budget')
        for _ in range(30):
            if not batch.describe_job_queues(jobQueues=[state['jq']])['jobQueues']:
                state['jq'] = None
                return
            time.sleep(5)
        raise AssertionError(f'job queue {jq_name} still describes after delete')

    def _disable_jq() -> None:
        if state['jq'] is None:
            return
        batch.update_job_queue(jobQueue=state['jq'], state='DISABLED')

    # Registered in dependency order so LIFO replays them as disable -> drop queue -> drop CE.
    ctx.on_cleanup(_drop_ce)
    state['ce'] = batch.create_compute_environment(
        computeEnvironmentName=ce_name, type='MANAGED', state='ENABLED',
        computeResources={'type': 'FARGATE', 'maxvCpus': 4, 'subnets': net.subnet_ids,
                          'securityGroupIds': [net.security_group_id]})['computeEnvironmentArn']
    ce = _poll(
        lambda: batch.describe_compute_environments(
            computeEnvironments=[state['ce']])['computeEnvironments'][0],
        lambda x: x['status'] in ('VALID', 'INVALID'), timeout_s=300.0,
        description=f'compute environment {ce_name} settled')
    assert ce['status'] == 'VALID', (
        f'compute environment {ce_name!r} reached status {ce["status"]!r} ({ce.get("statusReason")!r}), '
        f'not VALID'
    )

    ctx.on_cleanup(_drop_jq)
    state['jq'] = batch.create_job_queue(
        jobQueueName=jq_name, priority=1, state='ENABLED',
        computeEnvironmentOrder=[{'order': 1, 'computeEnvironment': state['ce']}])['jobQueueArn']
    ctx.on_cleanup(_disable_jq)
    jq = _poll(
        lambda: batch.describe_job_queues(jobQueues=[state['jq']])['jobQueues'][0],
        lambda x: x['status'] in ('VALID', 'INVALID'), timeout_s=300.0,
        description=f'job queue {jq_name} settled')
    assert jq['status'] == 'VALID', (
        f'job queue {jq_name!r} reached status {jq["status"]!r} ({jq.get("statusReason")!r}), not VALID'
    )
    return {'ce_name': ce_name, 'ce_arn': state['ce'], 'ce': ce,
            'jq_name': jq_name, 'jq_arn': state['jq'], 'jq': jq}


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


def _terminate(ctx, batch, job_id: str) -> None:
    """Register immediately after submit_job: an unterminated job holds queue capacity."""
    def _net() -> None:
        jobs = batch.describe_jobs(jobs=[job_id])['jobs']
        if jobs and jobs[0]['status'] in ('SUBMITTED', 'PENDING', 'RUNNABLE', 'STARTING', 'RUNNING'):
            batch.terminate_job(jobId=job_id, reason='sim2real check teardown')
            _poll(lambda: batch.describe_jobs(jobs=[job_id])['jobs'][0]['status'],
                  lambda s: s in ('SUCCEEDED', 'FAILED'), timeout_s=300.0,
                  description=f'job {job_id} settled')

    ctx.on_cleanup(_net)

if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
