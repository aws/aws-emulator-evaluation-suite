"""refarch-batch-fargate-compute-environment-omits-vcpu-floors."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refarch-batch-fargate-compute-environment-omits-vcpu-floors"
GROUP = 'environment-fidelity'
SERVICES = ['batch']


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """A Fargate compute environment stores no vCPU floors, empty instanceTypes/ec2Configuration
    lists and a service-linked serviceRole it was never sent; a queue's jobQueueType is derived
    from its compute environments' type, not supplied by the caller.
    """
    batch = ctx.client('batch')
    est = _fargate_queue(ctx)
    cr = est['ce']['computeResources']

    assert cr['type'] == 'FARGATE', f'computeResources.type is {cr["type"]!r}, expected FARGATE'
    assert cr['maxvCpus'] == 4, f'maxvCpus came back {cr["maxvCpus"]!r}, expected the 4 that was sent'
    for absent in ('minvCpus', 'desiredvCpus'):
        assert absent not in cr, (
            f'computeResources carries {absent!r}={cr.get(absent)!r}; Fargate has no instance floors '
            f'and real AWS stores neither key. Defaulting it to 0 invents a scale-from-zero EC2 '
            f'environment and answers the operator\'s question wrongly'
        )
    assert cr['instanceTypes'] == [], (
        f'instanceTypes came back {cr["instanceTypes"]!r}; an omitted list must be present and empty, '
        f'not absent and not populated'
    )
    assert cr['ec2Configuration'] == [], (
        f'ec2Configuration came back {cr["ec2Configuration"]!r}, expected an empty list'
    )
    assert est['ce']['type'] == 'MANAGED', f'type came back {est["ce"]["type"]!r}, expected MANAGED'
    assert est['ce']['state'] == 'ENABLED', f'state came back {est["ce"]["state"]!r}, expected ENABLED'
    assert est['ce']['serviceRole'].endswith('/AWSServiceRoleForBatch'), (
        f'serviceRole came back {est["ce"]["serviceRole"]!r}; no serviceRole was sent, so Batch must '
        f'fill in its own service-linked role and an absent or caller-shaped value is a different '
        f'trust story'
    )
    assert 'ecsClusterArn' in est['ce'], (
        f'the compute environment reports no ecsClusterArn: {sorted(est["ce"])!r} — a MANAGED '
        f'environment is backed by an ECS cluster Batch owns, and the ARN is how an operator finds it'
    )

    assert est['jq']['jobQueueType'] == 'ECS_FARGATE', (
        f'jobQueueType came back {est["jq"]["jobQueueType"]!r}, expected ECS_FARGATE — this field is '
        f'never sent, it is DERIVED from the compute environments in computeEnvironmentOrder'
    )
    assert est['jq']['computeEnvironmentOrder'] == [
        {'order': 1, 'computeEnvironment': est['ce_arn']}], (
        f'computeEnvironmentOrder came back {est["jq"]["computeEnvironmentOrder"]!r}, expected one '
        f'entry at order 1 naming {est["ce_arn"]!r} — a list of maps must survive as a list of maps'
    )
    assert est['jq']['priority'] == 1, f'priority came back {est["jq"]["priority"]!r}, expected 1'
    assert est['jq']['serviceEnvironmentOrder'] == [], (
        f'serviceEnvironmentOrder came back {est["jq"]["serviceEnvironmentOrder"]!r}, expected an '
        f'empty list'
    )
    listed = _list_queues(batch)
    assert est['jq_name'] in listed, (
        f'{est["jq_name"]!r} is not in the paginated queue listing ({len(listed)} queues found)'
    )


def _list_queues(batch) -> list:
    """PAGINATED: the account is shared, so page one is not the answer."""
    out = []
    if batch.can_paginate('describe_job_queues'):
        for page in batch.get_paginator('describe_job_queues').paginate():
            out.extend(q['jobQueueName'] for q in page['jobQueues'])
    else:
        out = [q['jobQueueName'] for q in batch.describe_job_queues()['jobQueues']]
    return out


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
        raise AssertionError(f'compute environment {ce_name} would not delete within 240s')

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
            raise AssertionError(f'job queue {jq_name} would not accept delete within 120s')
        for _ in range(30):
            if not batch.describe_job_queues(jobQueues=[state['jq']])['jobQueues']:
                state['jq'] = None
                return
            time.sleep(5)
        raise AssertionError(f'job queue {jq_name} still describes 150s after delete')

    def _disable_jq() -> None:
        batch.update_job_queue(jobQueue=state['jq'], state='DISABLED')

    # Registered in dependency order so LIFO replays them as disable -> drop queue -> drop CE.
    ctx.on_cleanup(_drop_ce)
    state['ce'] = batch.create_compute_environment(
        computeEnvironmentName=ce_name, type='MANAGED', state='ENABLED',
        computeResources={'type': 'FARGATE', 'maxvCpus': 4, 'subnets': net.subnet_ids,
                          'securityGroupIds': [net.security_group_id]},
        tags={'sim2real': CHECK})['computeEnvironmentArn']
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
        computeEnvironmentOrder=[{'order': 1, 'computeEnvironment': state['ce']}],
        tags={'sim2real': CHECK})['jobQueueArn']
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


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
