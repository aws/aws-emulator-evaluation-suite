"""refarch-batch-describe-jobs-over-one-hundred-ids-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-describe-jobs-over-one-hundred-ids-rejected"
GROUP = 'rejection'
SERVICES = ['batch', 'ec2', 'ecr', 'iam']

_TAGS = {'sim2real': CHECK}
_EXEC_POLICY = 'arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy'


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """DescribeJobs takes up to 100 job ids: 100 ids holding one real job return exactly that job,
    and the same list plus one more id is refused with ClientException, so a caller batching stale
    ids must chunk at 100 rather than rely on unknown ids being dropped."""
    batch = ctx.client('batch')
    jq_arn, jd_arn = _queue_and_definition(ctx)

    job_id = batch.submit_job(jobName=ctx.unique_name('sim2real-refarch-batch-job-'),
                              jobQueue=jq_arn, jobDefinition=jd_arn)['jobId']
    _terminate_on_cleanup(ctx, batch, job_id)

    unknown = [str(uuid.uuid4()) for _ in range(99)]
    at_cap = [job_id, *unknown]
    got = [j['jobId'] for j in batch.describe_jobs(jobs=at_cap)['jobs']]
    assert got == [job_id], (
        f'DescribeJobs for 100 ids (one real) returned {got!r}, expected only the real job'
    )

    over = [*at_cap, str(uuid.uuid4())]
    code, message, request_id = _error(lambda: batch.describe_jobs(jobs=over))
    assert code == 'ClientException', f'DescribeJobs for 101 ids: expected ClientException, got {code!r}'
    # Batch embeds the call's own request id in this message.
    expected_message = (
        'Error executing request, Exception : Maximum number of jobs supported is  100 ., '
        f'RequestId: {request_id}'
    )
    assert message == expected_message, (
        f'DescribeJobs for 101 ids: expected message {expected_message!r}, got {message!r}'
    )

    again = [j['jobId'] for j in batch.describe_jobs(jobs=at_cap)['jobs']]
    assert again == [job_id], f'the 100-id call after the refusal returned {again!r}'


def _error(fn):
    """(code, message, request_id) of the refusal; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return (exc.response['Error']['Code'], exc.response['Error'].get('Message'),
                exc.response['ResponseMetadata'].get('RequestId'))
    raise AssertionError(f'the call succeeded with {len(result.get("jobs", []))} jobs; it is refused')


def _poll(probe, predicate, *, timeout_s, interval_s=5.0, description='condition'):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f'{description} not met within {timeout_s}s; last {last!r}')
        time.sleep(interval_s)


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only not_found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise

    return run_undo


def _network(ctx) -> tuple[list[str], str]:
    """A VPC with no internet path, one subnet and one security group, all owned by this check."""
    ec2 = ctx.client('ec2')
    spec = [{'ResourceType': 'vpc', 'Tags': [{'Key': 'sim2real', 'Value': CHECK}]}]
    vpc = ec2.create_vpc(CidrBlock='10.42.0.0/16', TagSpecifications=spec)['Vpc']['VpcId']
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc), 'InvalidVpcID.NotFound'))
    zone = ec2.describe_availability_zones(
        Filters=[{'Name': 'state', 'Values': ['available']}])['AvailabilityZones'][0]['ZoneName']
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock='10.42.1.0/24', AvailabilityZone=zone,
                               TagSpecifications=[{'ResourceType': 'subnet',
                                                   'Tags': [{'Key': 'sim2real', 'Value': CHECK}]}]
                               )['Subnet']['SubnetId']
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet),
                                     'InvalidSubnetID.NotFound'))
    sg = ec2.create_security_group(GroupName=ctx.unique_name('sim2real-refarch-batch-sg-'),
                                   Description='batch compute environment', VpcId=vpc,
                                   TagSpecifications=[{'ResourceType': 'security-group',
                                                       'Tags': [{'Key': 'sim2real', 'Value': CHECK}]}]
                                   )['GroupId']
    ctx.on_cleanup(_retry_dependency(lambda: ec2.delete_security_group(GroupId=sg),
                                     'InvalidGroup.NotFound'))
    return [subnet], sg


def _retry_dependency(undo, not_found: str, budget_s: float = 600.0):
    """A cleanup retrying DependencyViolation while Fargate ENIs drain; any other failure raises."""

    def run_undo() -> None:
        deadline = time.monotonic() + budget_s
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response['Error']['Code']
                if code == not_found:
                    return
                if code != 'DependencyViolation' or time.monotonic() > deadline:
                    raise
            time.sleep(10)

    return run_undo


def _queue_and_definition(ctx) -> tuple[str, str]:
    """A Fargate compute environment, an enabled queue and a job definition; (queue, definition)."""
    batch = ctx.client('batch')
    ecr = ctx.client('ecr')
    iam = ctx.client('iam')
    subnets, sg = _network(ctx)

    ce_name = ctx.unique_name('sim2real-refarch-batch-ce-')
    ce_arn = batch.create_compute_environment(
        computeEnvironmentName=ce_name, type='MANAGED', state='ENABLED', tags=_TAGS,
        computeResources={'type': 'FARGATE', 'maxvCpus': 4, 'subnets': subnets,
                          'securityGroupIds': [sg]})['computeEnvironmentArn']
    ctx.on_cleanup(lambda: _drop_compute_environment(batch, ce_arn))
    ce = _poll(lambda: batch.describe_compute_environments(
        computeEnvironments=[ce_arn])['computeEnvironments'][0],
        lambda x: x['status'] in ('VALID', 'INVALID'), timeout_s=300.0,
        description=f'compute environment {ce_name} settles')
    assert ce['status'] == 'VALID', f'compute environment reached {ce["status"]!r}: {ce.get("statusReason")!r}'

    jq_arn = batch.create_job_queue(
        jobQueueName=ctx.unique_name('sim2real-refarch-batch-jq-'), priority=1, state='ENABLED',
        tags=_TAGS, computeEnvironmentOrder=[{'order': 1, 'computeEnvironment': ce_arn}]
    )['jobQueueArn']
    ctx.on_cleanup(lambda: _drop_job_queue(batch, jq_arn))
    jq = _poll(lambda: batch.describe_job_queues(jobQueues=[jq_arn])['jobQueues'][0],
               lambda x: x['status'] in ('VALID', 'INVALID'), timeout_s=300.0,
               description='job queue settles')
    assert jq['status'] == 'VALID', f'job queue reached {jq["status"]!r}: {jq.get("statusReason")!r}'

    repo = ctx.unique_name('sim2real-refarch-batch-repo-')
    uri = ecr.create_repository(repositoryName=repo)['repository']['repositoryUri']
    ctx.on_cleanup(_teardown(lambda: ecr.delete_repository(repositoryName=repo, force=True),
                             'RepositoryNotFoundException'))
    role = ctx.unique_name('sim2real-refarch-batch-exec-')
    trust = {'Version': '2012-10-17', 'Statement': [{
        'Effect': 'Allow', 'Principal': {'Service': 'ecs-tasks.amazonaws.com'},
        'Action': 'sts:AssumeRole'}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{'Key': 'sim2real', 'Value': CHECK}])['Role']['Arn']
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), 'NoSuchEntity'))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY),
                             'NoSuchEntity'))
    jd_arn = batch.register_job_definition(
        jobDefinitionName=ctx.unique_name('sim2real-refarch-batch-jd-'), type='container',
        platformCapabilities=['FARGATE'], tags=_TAGS,
        containerProperties={'image': f'{uri}:1.0', 'executionRoleArn': role_arn,
                             'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                                      {'type': 'MEMORY', 'value': '512'}]}
    )['jobDefinitionArn']
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=jd_arn))
    return jq_arn, jd_arn


def _drop_job_queue(batch, jq_arn: str) -> None:
    """Disable, wait for VALID, delete, and wait until the queue no longer describes."""
    if not batch.describe_job_queues(jobQueues=[jq_arn])['jobQueues']:
        return
    batch.update_job_queue(jobQueue=jq_arn, state='DISABLED')
    _poll(lambda: batch.describe_job_queues(jobQueues=[jq_arn])['jobQueues'][0]['status'],
          lambda s: s in ('VALID', 'INVALID'), timeout_s=300.0, description='queue disabled')
    batch.delete_job_queue(jobQueue=jq_arn)
    _poll(lambda: batch.describe_job_queues(jobQueues=[jq_arn])['jobQueues'],
          lambda qs: not qs or qs[0]['status'] == 'DELETED', timeout_s=600.0, interval_s=10.0,
          description='queue deleted')


def _drop_compute_environment(batch, ce_arn: str) -> None:
    """Disable, wait for VALID, delete once no queue references it, and wait until it is gone."""
    if not batch.describe_compute_environments(computeEnvironments=[ce_arn])['computeEnvironments']:
        return
    batch.update_compute_environment(computeEnvironment=ce_arn, state='DISABLED')
    _poll(lambda: batch.describe_compute_environments(
        computeEnvironments=[ce_arn])['computeEnvironments'][0]['status'],
        lambda s: s in ('VALID', 'INVALID'), timeout_s=300.0, description='environment disabled')
    deadline = time.monotonic() + 600.0
    while True:
        try:
            batch.delete_compute_environment(computeEnvironment=ce_arn)
            break
        except ClientError as exc:
            # A queue still DELETING keeps the environment referenced for a while.
            if exc.response['Error']['Code'] != 'ClientException' or time.monotonic() > deadline:
                raise
        time.sleep(15)
    _poll(lambda: batch.describe_compute_environments(
        computeEnvironments=[ce_arn])['computeEnvironments'],
        lambda envs: not envs or envs[0]['status'] == 'DELETED', timeout_s=900.0, interval_s=15.0,
        description='environment deleted')


def _terminate_on_cleanup(ctx, batch, job_id: str) -> None:
    """Terminate the job if it is still live and wait for its terminal state."""

    def _net() -> None:
        jobs = batch.describe_jobs(jobs=[job_id])['jobs']
        if jobs and jobs[0]['status'] not in ('SUCCEEDED', 'FAILED'):
            batch.terminate_job(jobId=job_id, reason='sim2real check teardown')
            _poll(lambda: batch.describe_jobs(jobs=[job_id])['jobs'][0]['status'],
                  lambda s: s in ('SUCCEEDED', 'FAILED'), timeout_s=300.0,
                  description=f'job {job_id} settles')

    ctx.on_cleanup(_net)


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
