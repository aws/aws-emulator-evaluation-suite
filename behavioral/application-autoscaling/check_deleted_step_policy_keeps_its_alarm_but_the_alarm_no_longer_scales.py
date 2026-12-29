"""deleted-step-policy-keeps-its-alarm-but-the-alarm-no-longer-scales."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-step-policy-keeps-its-alarm-but-the-alarm-no-longer-scales'
GROUP = 'scaling-policies'
SERVICES = ['application-autoscaling']

_NS = 'ecs'
_DIM = 'ecs:service:DesiredCount'
_IMAGE = ('public.ecr.aws/amazonlinux/amazonlinux@sha256:'
          '47a249649c57ca32b2d4bd5f46149383d5852610eb2c6230e33ce9c3ab8c8459')
_STEP = {
    'AdjustmentType': 'ChangeInCapacity',
    'Cooldown': 60,
    'MetricAggregationType': 'Maximum',
    'StepAdjustments': [{'MetricIntervalLowerBound': 0.0, 'ScalingAdjustment': 1}],
}


def _ignoring(undo, *gone_codes):
    """Cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in gone_codes:
                return
            raise
    return run_undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(f'the call was expected to be refused but returned {got!r}')


def _wait_for(read, done, *, timeout_s, what):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f'timed out after {timeout_s}s waiting for {what}; last {value!r}')
        time.sleep(2.0)


def _remove_service(ecs, cluster, service):
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'ServiceNotFoundException':
            return
        raise
    ecs.get_waiter('services_inactive').wait(
        cluster=cluster, services=[service], WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _remove_task_definition(ecs, arn):
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _activities(aas, resource_id):
    acts = []
    for page in aas.get_paginator('describe_scaling_activities').paginate(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM):
        acts.extend(page['ScalingActivities'])
    return acts


def _desired(ecs, cluster, service):
    return ecs.describe_services(cluster=cluster, services=[service])['services'][0]['desiredCount']


# timing:real-time — metric: 10 s https://docs.aws.amazon.com/autoscaling/application/userguide/step-scaling-policy-overview.html
@tags('axis:negative-delivery', 'cap:c1', 'cap:c4', 'concern:metrics',
      'concern:negative-classes', 'concern:representation', 'plane:control', 'timing:real-time')
def run(ctx) -> None:
    """Deleting a step scaling policy keeps its CloudWatch alarm but removes the policy from the
    alarm's actions, so the alarm in ALARM no longer scales the service, while a twin still does.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeleteScalingPolicy.html
    """
    ecs = ctx.client('ecs')
    aas = ctx.client('application-autoscaling')
    cw = ctx.client('cloudwatch')

    cluster = ctx.unique_name('sim2real-behav-aas-stpdel-')
    ecs.create_cluster(clusterName=cluster, tags=[{'key': 'sim2real', 'value': CHECK}])
    ctx.on_cleanup(_ignoring(lambda: ecs.delete_cluster(cluster=cluster), 'ClusterNotFoundException'))
    family = ctx.unique_name('sim2real-behav-aas-stpdel-td-')
    task_def = ecs.register_task_definition(
        family=family, requiresCompatibilities=['EC2'], networkMode='bridge',
        containerDefinitions=[{'name': 'idle', 'image': _IMAGE, 'memory': 32,
                               'essential': True}],
        tags=[{'key': 'sim2real', 'value': CHECK}])['taskDefinition']['taskDefinitionArn']
    ctx.on_cleanup(lambda: _remove_task_definition(ecs, task_def))

    # The cluster has no container instances, so a raised desired count never places a task.
    arms = {}
    for arm in ('gone', 'kept'):
        service = ctx.unique_name(f'sim2real-behav-aas-stpdel-{arm}-')
        ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=task_def,
                           desiredCount=0, launchType='EC2',
                           tags=[{'key': 'sim2real', 'value': CHECK}])
        ctx.on_cleanup(lambda s=service: _remove_service(ecs, cluster, s))
        resource_id = f'service/{cluster}/{service}'
        aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                     ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=3,
                                     Tags={'sim2real': CHECK})
        ctx.on_cleanup(_ignoring(
            lambda r=resource_id: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM),
            'ObjectNotFoundException'))
        policy = ctx.unique_name(f'sim2real-behav-aas-stpdel-{arm}-pol-')
        policy_arn = aas.put_scaling_policy(
            PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
            ScalableDimension=_DIM, PolicyType='StepScaling',
            StepScalingPolicyConfiguration=_STEP)['PolicyARN']
        ctx.on_cleanup(_ignoring(
            lambda p=policy, r=resource_id: aas.delete_scaling_policy(
                PolicyName=p, ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM),
            'ObjectNotFoundException'))
        assert re.fullmatch(
            rf'arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}:scalingPolicy:'
            rf'[0-9a-f-]+:resource/ecs/{re.escape(resource_id)}:policyName/{re.escape(policy)}',
            policy_arn), (
            f'PutScalingPolicy returned a policy ARN of unexpected form: {policy_arn!r}')
        alarm = ctx.unique_name(f'sim2real-behav-aas-stpdel-{arm}-alarm-')
        cw.put_metric_alarm(
            AlarmName=alarm, Namespace='Sim2Real/StepPolicyDelete', MetricName='Backlog',
            Dimensions=[{'Name': 'Service', 'Value': service}], Statistic='Maximum',
            Period=10, EvaluationPeriods=1, Threshold=10.0, TreatMissingData='ignore',
            ComparisonOperator='GreaterThanOrEqualToThreshold', AlarmActions=[policy_arn],
            Tags=[{'Key': 'sim2real', 'Value': CHECK}])
        ctx.on_cleanup(_ignoring(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]),
                                 'ResourceNotFound'))
        arms[arm] = {'service': service, 'resource_id': resource_id, 'policy': policy,
                     'policy_arn': policy_arn, 'alarm': alarm}

    gone = arms['gone']
    listed = _wait_for(
        lambda: aas.describe_scaling_policies(
            ServiceNamespace=_NS, ResourceId=gone['resource_id'],
            ScalableDimension=_DIM)['ScalingPolicies'],
        lambda ps: len(ps) == 1 and [a['AlarmName'] for a in ps[0].get('Alarms', [])]
        == [gone['alarm']],
        timeout_s=60, what='the step policy listing the alarm that invokes it')
    assert listed[0]['PolicyName'] == gone['policy'], (
        f'the listed policy is {listed[0]["PolicyName"]!r}, expected {gone["policy"]!r}')

    aas.delete_scaling_policy(PolicyName=gone['policy'], ServiceNamespace=_NS,
                              ResourceId=gone['resource_id'], ScalableDimension=_DIM)

    kept_alarm = _wait_for(
        lambda: cw.describe_alarms(AlarmNames=[gone['alarm']])['MetricAlarms'],
        lambda alarms: len(alarms) == 1 and alarms[0]['AlarmActions'] == [],
        timeout_s=60, what='the deleted policy leaving its alarm in place with no actions')
    assert kept_alarm[0]['AlarmName'] == gone['alarm'], (
        f'describe_alarms answered for {kept_alarm[0]["AlarmName"]!r}')
    twin_alarm = cw.describe_alarms(AlarmNames=[arms['kept']['alarm']])['MetricAlarms']
    assert [a['AlarmActions'] for a in twin_alarm] == [[arms['kept']['policy_arn']]], (
        f'the twin alarm actions are {[a["AlarmActions"] for a in twin_alarm]!r}; deleting one '
        f'policy must leave the other policy on its own alarm')

    _wait_for(lambda: aas.describe_scaling_policies(
        ServiceNamespace=_NS, ResourceId=gone['resource_id'],
        ScalableDimension=_DIM)['ScalingPolicies'], lambda ps: ps == [], timeout_s=60,
        what='the deleted policy to stop listing')
    code, message = _refusal(lambda: aas.delete_scaling_policy(
        PolicyName=gone['policy'], ServiceNamespace=_NS, ResourceId=gone['resource_id'],
        ScalableDimension=_DIM))
    expected = ('ObjectNotFoundException',
                f'No scaling policy found for service namespace: {_NS}, resource ID: '
                f'{gone["resource_id"]}, scalable dimension: {_DIM}, policy name: '
                f'{gone["policy"]}')
    assert (code, message) == expected, (
        f'a repeat delete of the step policy answered {(code, message)!r}, expected {expected!r}')

    # One high-resolution datapoint above the threshold breaches both alarms in one period.
    cw.put_metric_data(Namespace='Sim2Real/StepPolicyDelete', MetricData=[
        {'MetricName': 'Backlog', 'Dimensions': [{'Name': 'Service', 'Value': arms[arm]['service']}],
         'Value': 20.0, 'Unit': 'Count', 'StorageResolution': 1} for arm in ('gone', 'kept')])

    kept = arms['kept']
    # No container instance can run the task, so the activity waits on ECS fulfilment; the
    # graded effect is the activity's cause and the desired count ECS reports.
    twin_cause = f'monitor alarm {kept["alarm"]} in state ALARM triggered policy {kept["policy"]}'
    twin_acts = _wait_for(
        lambda: _activities(aas, kept['resource_id']),
        lambda acts: any(a['Cause'] == twin_cause for a in acts),
        timeout_s=300, what='the twin alarm scaling its service through its live policy')
    # An alarm that stays in ALARM may step again once the cooldown ends, so the first step is
    # graded (newest first) and any later one must stay one unit at a time under the maximum.
    steps = [a['Description'] for a in reversed(twin_acts) if a['Cause'] == twin_cause]
    assert steps[0] == 'Setting desired count to 1.' and set(steps) <= {
        f'Setting desired count to {n}.' for n in (1, 2, 3)}, (
        f'the twin activities are {[(a["Cause"], a["Description"]) for a in twin_acts]!r}')
    twin_desired = _wait_for(lambda: _desired(ecs, cluster, kept['service']),
                             lambda d: d >= 1, timeout_s=60,
                             what='the twin service desired count leaving 0')
    assert twin_desired <= 3, f'the twin desired count {twin_desired} passed the maximum of 3'

    # The twin scaled from the same alarm state change, so the subject's silence is the
    # deleted policy and not an alarm that never acted.
    breached = _wait_for(
        lambda: cw.describe_alarms(AlarmNames=[gone['alarm']])['MetricAlarms'],
        lambda alarms: [a['StateValue'] for a in alarms] == ['ALARM'], timeout_s=120,
        what='the alarm of the deleted policy reaching ALARM on the same datapoint')
    assert breached[0]['AlarmActions'] == [], breached[0]['AlarmActions']
    subject_acts = _activities(aas, gone['resource_id'])
    assert subject_acts == [], (
        f'the service whose policy was deleted recorded scaling activities: '
        f'{[(a["Cause"], a["Description"]) for a in subject_acts]!r}')
    subject_desired = _desired(ecs, cluster, gone['service'])
    assert subject_desired == 0, (
        f'the service whose policy was deleted has desired count {subject_desired}, expected 0')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
