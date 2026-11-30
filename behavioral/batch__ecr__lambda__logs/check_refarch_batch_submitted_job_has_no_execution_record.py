"""refarch-batch-submitted-job-has-no-execution-record."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-submitted-job-has-no-execution-record"
GROUP = 'environment-fidelity'
SERVICES = ['batch']


@tags('axis:happy-path', 'cap:c4', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """An accepted submission carries a jobId but NO execution record: no attempt, no start, no stop.

    DescribeJobs right after SubmitJob must show the queued job with empty attempts and no
    startedAt/stoppedAt, or a 200 with a jobId wrongly reads as "the job started".
    """
    batch = ctx.client('batch')
    ecr = ctx.client('ecr')
    iam = ctx.client('iam')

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

    submitted = batch.submit_job(jobName=ctx.unique_name('sim2real-refarch-batch-job-'),
                                 jobQueue=est['jq_arn'], jobDefinition=reg['jobDefinitionArn'])
    job_id = submitted['jobId']
    _terminate(ctx, batch, job_id)

    assert set(submitted) >= {'jobId', 'jobName', 'jobArn'}, (
        f'SubmitJob returned {sorted(k for k in submitted if k != "ResponseMetadata")!r}; the caller '
        f'needs jobId, jobName and jobArn'
    )
    assert job_id in submitted['jobArn'], (
        f'the returned jobArn {submitted["jobArn"]!r} does not contain the jobId {job_id!r}'
    )

    jobs = batch.describe_jobs(jobs=[job_id])['jobs']
    assert len(jobs) == 1, f'DescribeJobs returned {len(jobs)} jobs for the id SubmitJob just issued'
    job = jobs[0]

    assert job['attempts'] == [], (
        f'the accepted job reports attempts={job["attempts"]!r}; a submission that has only been '
        f'queued has made no attempt, and an invented attempt is what turns a 200 into a false '
        f'"the job started"'
    )
    for absent in ('startedAt', 'stoppedAt'):
        assert absent not in job, (
            f'the accepted job carries {absent!r}={job.get(absent)!r}; neither exists until a '
            f'container is placed, and synthesising one answers the operator\'s question wrongly'
        )
    assert 'createdAt' in job, (
        f'the accepted job has no createdAt: {sorted(job)!r} — acceptance into the queue IS a '
        f'timestamped event, and it is the only one that has happened'
    )
    assert job['jobQueue'] == est['jq_arn'], (
        f'the job reports queue {job["jobQueue"]!r}, expected {est["jq_arn"]!r}'
    )
    assert job['container']['image'] == uri, (
        f'the job resolved image {job["container"]["image"]!r}, expected the untagged {uri!r} from '
        f'its job definition'
    )
    assert 'exitCode' not in job['container'], (
        f'the job container reports exitCode={job["container"].get("exitCode")!r} before anything ran'
    )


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

    Fargate rather than EC2 deliberately: a MANAGED EC2 compute environment makes
    Batch create an ECS cluster, an Auto Scaling group and a launch template that Batch owns, so no
    check can remove them. A Fargate compute environment holds no capacity at rest and its teardown
    is bounded.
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
                batch.delete_compute_environment(computeEnvironment=state['ce'])
                state['ce'] = None
                return
            time.sleep(5)
        raise AssertionError(f'compute environment {ce_name} would not reach DISABLED/VALID within 240s')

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
            raise AssertionError(f'job queue {jq_name} delete never accepted after 120s of retries')
        for _ in range(30):
            if not batch.describe_job_queues(jobQueues=[state['jq']])['jobQueues']:
                state['jq'] = None
                return
            time.sleep(5)
        raise AssertionError(f'job queue {jq_name} still describes 150s after delete')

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
        if jobs and jobs[0]['status'] in ('SUBMITTED', 'PENDING', 'RUNNABLE', 'STARTING',
                                          'RUNNING'):
            batch.terminate_job(jobId=job_id, reason='sim2real check teardown')
            _poll(lambda: batch.describe_jobs(jobs=[job_id])['jobs'][0]['status'],
                  lambda s: s in ('SUCCEEDED', 'FAILED'), timeout_s=300.0,
                  description=f'job {job_id} settled')

    ctx.on_cleanup(_net)

if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
