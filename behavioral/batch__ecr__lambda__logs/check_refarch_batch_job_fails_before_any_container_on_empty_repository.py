"""refarch-batch-job-fails-before-any-container-on-empty-repository."""
from __future__ import annotations

import json
import sys
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-job-fails-before-any-container-on-empty-repository"
GROUP = 'environment-fidelity'
SERVICES = ['batch', 'ecr', 'logs']

#: Real AWS takes about 122 s from SUBMITTED to FAILED for a Fargate job whose image cannot pull.
_JOB_TERMINAL_DEADLINE_S = 600


@tags('axis:happy-path', 'cap:c3', 'cap:c4', 'concern:data-plane', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """A job whose ECR image is missing goes FAILED without ever RUNNING or recording an exitCode.

    Its declared log group stays empty, while a control group that was written to lists its stream.
    """
    batch = ctx.client('batch')
    ecr = ctx.client('ecr')
    iam = ctx.client('iam')
    logs = ctx.client('logs')

    # Order matters: the queue's cleanups are registered first so LIFO runs them last; otherwise the
    # repository and role cleanups run after the slow compute-environment teardown and leak.
    est = _fargate_queue(ctx)

    repo = ctx.unique_name('sim2real-refarch-batch-repo-')
    uri = ecr.create_repository(repositoryName=repo)['repository']['repositoryUri']
    ctx.on_cleanup(lambda: ecr.delete_repository(repositoryName=repo, force=True))
    assert ecr.list_images(repositoryName=repo)['imageIds'] == [], (
        'the repository is not empty, so a pull failure would not be attributable to the missing image'
    )

    # The group the scenario's stack DECLARES, and which the job definition never overrides.
    declared = ctx.unique_name('/aws/batch/sim2real-refarch-batch-declared-')
    logs.create_log_group(logGroupName=declared)
    ctx.on_cleanup(lambda: _reap_log_group(logs, declared))

    exec_role = _execution_role(ctx, iam)
    reg = batch.register_job_definition(
        jobDefinitionName=ctx.unique_name('sim2real-refarch-batch-jd-'), type='container',
        platformCapabilities=['FARGATE'],
        containerProperties={'image': uri, 'executionRoleArn': exec_role,
                             'resourceRequirements': [{'type': 'VCPU', 'value': '0.25'},
                                                      {'type': 'MEMORY', 'value': '512'}],
                             'networkConfiguration': {'assignPublicIp': 'ENABLED'}})
    ctx.on_cleanup(lambda: batch.deregister_job_definition(jobDefinition=reg['jobDefinitionArn']))

    job_id = batch.submit_job(jobName=ctx.unique_name('sim2real-refarch-batch-job-'),
                              jobQueue=est['jq_arn'],
                              jobDefinition=reg['jobDefinitionArn'])['jobId']
    _terminate(ctx, batch, job_id)

    seen: list = []

    def _snapshot() -> dict:
        job = batch.describe_jobs(jobs=[job_id])['jobs'][0]
        if job['status'] not in seen:
            seen.append(job['status'])
        return job

    job = _poll(_snapshot, lambda j: j['status'] in ('SUCCEEDED', 'FAILED'),
                timeout_s=float(_JOB_TERMINAL_DEADLINE_S), interval_s=10.0,
                description=f'job {job_id} reached a terminal state')

    assert job['status'] == 'FAILED', (
        f'the job reached {job["status"]!r} against an empty repository; SUCCEEDED means an image '
        f'was pulled from a repository that holds none'
    )
    assert 'RUNNING' not in seen, (
        f'the job passed through {seen!r}; it must never reach RUNNING, because RUNNING means a '
        f'container started and no container can start without an image'
    )
    # The first read lands after SubmitJob returns, so the scheduler may already have advanced
    # the job past SUBMITTED; it is graded as a pre-RUNNING status.
    assert seen[0] in ('SUBMITTED', 'PENDING', 'RUNNABLE', 'STARTING', 'FAILED'), (
        f'the observed status sequence began {seen!r}; a submitted job enters the queue before it '
        f'runs'
    )
    assert job.get('statusReason'), (
        f'the FAILED job carries statusReason={job.get("statusReason")!r}; a terminal failure with '
        f'no reason gives the operator nothing to diagnose'
    )
    assert len(job['attempts']) == 1, (
        f'the job recorded {len(job["attempts"])} attempts, expected exactly 1'
    )
    attempt = job['attempts'][0]
    # STARTING itself can last less than one poll interval (measured: SUBMITTED then FAILED at
    # 10 s sampling), so the transient status is not the evidence. The attempt's task ARN is: Batch
    # only records one once it has placed the task, i.e. the pull was really attempted.
    assert attempt['container'].get('taskArn'), (
        f'the attempt carries no taskArn (observed statuses {seen!r}); Batch places the task and '
        f'only then discovers the image is unpullable, so a failure with no placed task means the '
        f'pull was never attempted'
    )
    assert 'exitCode' not in attempt['container'], (
        f'the attempt reports exitCode={attempt["container"].get("exitCode")!r}; there is no exit '
        f'code because no process ever ran, and inventing one turns an image-pull failure into an '
        f'application failure'
    )
    assert attempt['container'].get('logStreamName'), (
        f'the attempt reports logStreamName={attempt["container"].get("logStreamName")!r}; Batch '
        f'assigns a stream name for the DEFAULT awslogs group even when the pull fails, and that '
        f'name is the evidence that output would not have gone to the declared group'
    )
    assert declared not in attempt['container']['logStreamName'], (
        f'the assigned logStreamName {attempt["container"]["logStreamName"]!r} names the declared '
        f'group {declared!r}; with no logConfiguration override the stream belongs to Batch\'s own '
        f'default group and must not be qualified by the declared one'
    )

    streams = _list_streams(logs, declared)
    assert streams == [], (
        f'the declared log group {declared!r} lists streams {streams!r} after a job that never ran a '
        f'container — the group being empty is the observation the operator started from'
    )

    # The differential barrier: the same operation, against a group that WAS written to.
    control = ctx.unique_name('/aws/batch/sim2real-refarch-batch-control-')
    logs.create_log_group(logGroupName=control)
    ctx.on_cleanup(lambda: _reap_log_group(logs, control))
    logs.create_log_stream(logGroupName=control, logStreamName='sim2real-control')
    logs.put_log_events(logGroupName=control, logStreamName='sim2real-control',
                        logEvents=[{'timestamp': int(time.time() * 1000),
                                    'message': 'sim2real control line'}])
    got = _poll(lambda: _list_streams(logs, control), lambda s: s == ['sim2real-control'],
                timeout_s=60.0, interval_s=3.0,
                description=f'control group {control} lists its stream')
    assert got == ['sim2real-control'], (
        f'the control group lists {got!r}; DescribeLogStreams returns nothing for a group that HAS a '
        f'stream, so the empty declared group above is not evidence of anything'
    )


def _list_streams(logs, group: str) -> list:
    """Every stream name in the group, across all pages."""
    out = []
    if logs.can_paginate('describe_log_streams'):
        for page in logs.get_paginator('describe_log_streams').paginate(logGroupName=group):
            out.extend(s['logStreamName'] for s in page['logStreams'])
    else:
        out = [s['logStreamName'] for s in logs.describe_log_streams(logGroupName=group)['logStreams']]
    return sorted(out)


def _reap_log_group(logs, group: str) -> None:
    """Delete the group in a bounded loop until it stays gone.

    A buffered log stream can flush after a delete and recreate the group.
    """
    for _ in range(6):
        try:
            logs.delete_log_group(logGroupName=group)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ResourceNotFoundException':
                raise RuntimeError(f'could not delete {group}: {exc}') from exc
        time.sleep(2)
        back = logs.describe_log_groups(logGroupNamePrefix=group)['logGroups']
        if not any(g['logGroupName'] == group for g in back):
            return
    raise RuntimeError(f'log group {group} kept reappearing after 6 delete rounds')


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

    Fargate, not managed EC2: EC2 makes Batch own an ECS cluster, ASG and launch template.
    """
    batch = ctx.client('batch')
    ec2 = ctx.client('ec2')

    # The check owns its network, and its teardown is registered before the compute environment's
    # so LIFO removes the network last, after Fargate has released its ENIs.
    subnets, sg = _own_network(ctx, ec2)

    ce_name = ctx.unique_name('sim2real-refarch-batch-ce-')
    jq_name = ctx.unique_name('sim2real-refarch-batch-jq-')
    state = {'ce': None, 'jq': None}

    def _drop_ce() -> None:
        """DISABLE, then delete: AWS rejects deleting an ENABLED compute environment.

        The environment must reach status VALID again after the disable before the delete is accepted.
        """
        if state['ce'] is None:
            return
        try:
            batch.update_compute_environment(computeEnvironment=state['ce'], state='DISABLED')
        except ClientError as exc:
            raise RuntimeError(
                f'could not disable compute environment {ce_name}: {exc}'
            ) from exc
        for _ in range(48):
            try:
                current = batch.describe_compute_environments(
                    computeEnvironments=[state['ce']])['computeEnvironments']
            except ClientError as exc:
                raise RuntimeError(f'compute environment {ce_name}: {exc}') from exc
            if not current:
                state['ce'] = None
                return
            if current[0]['state'] == 'DISABLED' and current[0]['status'] == 'VALID':
                try:
                    batch.delete_compute_environment(computeEnvironment=state['ce'])
                    state['ce'] = None
                    return
                except ClientError as exc:
                    if exc.response['Error']['Code'] != 'ClientException':
                        raise RuntimeError(f'compute environment {ce_name}: {exc}') from exc
            time.sleep(5)
        raise RuntimeError(f'compute environment {ce_name} would not delete')

    def _drop_jq() -> None:
        if state['jq'] is None:
            return
        for _ in range(12):
            try:
                batch.delete_job_queue(jobQueue=state['jq'])
                break
            except ClientError as exc:
                if exc.response['Error']['Code'] != 'ClientException':
                    raise RuntimeError(f'job queue {jq_name}: {exc}') from exc
                time.sleep(10)
        for _ in range(30):
            if not batch.describe_job_queues(jobQueues=[state['jq']])['jobQueues']:
                state['jq'] = None
                return
            time.sleep(5)
        raise RuntimeError(f'job queue {jq_name} still describes after delete')

    def _disable_jq() -> None:
        if state['jq'] is None:
            return
        try:
            batch.update_job_queue(jobQueue=state['jq'], state='DISABLED')
        except ClientError as exc:
            raise RuntimeError(f'could not disable job queue {jq_name}: {exc}') from exc

    # Registered in dependency order so LIFO replays them as disable -> drop queue -> drop CE.
    ctx.on_cleanup(_drop_ce)
    state['ce'] = batch.create_compute_environment(
        computeEnvironmentName=ce_name, type='MANAGED', state='ENABLED',
        computeResources={'type': 'FARGATE', 'maxvCpus': 4, 'subnets': subnets,
                          'securityGroupIds': [sg]})['computeEnvironmentArn']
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


def _own_network(ctx, ec2) -> tuple:
    """(subnet ids, security group id) in a tagged VPC this check creates and tears down.

    One public subnet behind an internet gateway, so a Fargate task with a public IP reaches ECR,
    and the VPC's own default security group. Every delete retries while Fargate ENIs drain.
    """
    tags = [{'Key': 'sim2real', 'Value': CHECK},
            {'Key': 'Name', 'Value': ctx.unique_name('sim2real-refarch-batch-vpc-')}]
    vpc = ec2.create_vpc(CidrBlock='10.183.0.0/16', TagSpecifications=[
        {'ResourceType': 'vpc', 'Tags': tags}])['Vpc']['VpcId']
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_vpc(VpcId=vpc)))
    ec2.get_waiter('vpc_available').wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    az = sorted(z['ZoneName'] for z in ec2.describe_availability_zones(
        Filters=[{'Name': 'state', 'Values': ['available']}])['AvailabilityZones'])[0]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock='10.183.1.0/24', AvailabilityZone=az,
                               TagSpecifications=[{'ResourceType': 'subnet', 'Tags': tags}]
                               )['Subnet']['SubnetId']
    ctx.on_cleanup(lambda: _delete_with_retry(lambda: ec2.delete_subnet(SubnetId=subnet)))
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {'ResourceType': 'internet-gateway', 'Tags': tags}])['InternetGateway']['InternetGatewayId']
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)))
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _delete_with_retry(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    rt = ec2.describe_route_tables(Filters=[{'Name': 'vpc-id', 'Values': [vpc]}])['RouteTables']
    ec2.create_route(RouteTableId=rt[0]['RouteTableId'], DestinationCidrBlock='0.0.0.0/0',
                     GatewayId=igw)
    sg = ec2.describe_security_groups(Filters=[
        {'Name': 'vpc-id', 'Values': [vpc]},
        {'Name': 'group-name', 'Values': ['default']}])['SecurityGroups'][0]['GroupId']
    return [subnet], sg


def _delete_with_retry(fn, timeout_s: float = 600.0) -> None:
    """Retry a network delete while Fargate ENIs drain (DependencyViolation); raise otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response['Error']['Code']
            if code.endswith('.NotFound') or code == 'Gateway.NotAttached':
                return
            if code != 'DependencyViolation' or time.monotonic() > deadline:
                raise
            time.sleep(15)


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
        try:
            jobs = batch.describe_jobs(jobs=[job_id])['jobs']
            if jobs and jobs[0]['status'] in ('SUBMITTED', 'PENDING', 'RUNNABLE', 'STARTING',
                                              'RUNNING'):
                batch.terminate_job(jobId=job_id, reason='sim2real check teardown')
                _poll(lambda: batch.describe_jobs(jobs=[job_id])['jobs'][0]['status'],
                      lambda s: s in ('SUCCEEDED', 'FAILED'), timeout_s=300.0,
                      description=f'job {job_id} settled')
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if (
                not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
            ):
                raise RuntimeError(
                    f'job {job_id} not terminated: {type(exc).__name__}: {exc}'
                ) from exc

    ctx.on_cleanup(_net)

if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
