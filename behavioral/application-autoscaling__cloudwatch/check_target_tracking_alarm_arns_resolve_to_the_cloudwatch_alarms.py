"""target-tracking-alarm-arns-resolve-to-the-cloudwatch-alarms."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'target-tracking-alarm-arns-resolve-to-the-cloudwatch-alarms'
GROUP = 'alarm-identity'
SERVICES = ['application-autoscaling', 'cloudwatch']

_NS = 'dynamodb'
_DIM = 'dynamodb:table:ReadCapacityUnits'
_POLICY_ARN = re.compile(
    r'arn:(aws[a-z-]*):autoscaling:(?P<region>[a-z0-9-]+):(?P<account>\d{12}):scalingPolicy:'
    r'[0-9a-f-]{36}:resource/dynamodb/table/(?P<table>[^:]+):policyName/(?P<policy>.+)')


def _teardown(undo, *not_found):
    """A cleanup that raises on any failure but the resource's own not-found codes."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise
    return run_undo


def _until(read, done, *, budget_s, what):
    """Re-read until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f'{what} did not settle within {budget_s}s; last read {value!r}')
        time.sleep(2)


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response['Error'].get('Code'), exc.response['Error'].get('Message')
    raise AssertionError(f'the call was expected to be refused but returned {got!r}')


def _table(ctx, ddb, name):
    ddb.create_table(
        TableName=name, BillingMode='PROVISIONED',
        AttributeDefinitions=[{'AttributeName': 'k', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'k', 'KeyType': 'HASH'}],
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, name), 'ResourceNotFoundException'))
    ddb.get_waiter('table_exists').wait(TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter('table_not_exists').wait(TableName=name,
                                            WaiterConfig={'Delay': 2, 'MaxAttempts': 20})


def _cw_alarms(cw, names):
    """Name -> alarm for each of ``names`` CloudWatch currently holds."""
    found = {}
    for page in cw.get_paginator('describe_alarms').paginate(AlarmNames=list(names),
                                                             AlarmTypes=['MetricAlarm']):
        for alarm in page['MetricAlarms']:
            found[alarm['AlarmName']] = alarm
    return found


@tags('axis:happy-path', 'cap:c1', 'concern:negative-classes', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """Each AlarmARN a target-tracking PutScalingPolicy returns is the ARN CloudWatch gives that
    alarm: it names the policy in its actions, answers ListTagsForResource with no tags,
    and stops resolving once the policy is deleted."""
    ddb = ctx.client('dynamodb')
    aas = ctx.client('application-autoscaling')
    cw = ctx.client('cloudwatch')
    table = ctx.unique_name('sim2real-xsvc-aas-arn-')
    resource_id = f'table/{table}'
    policy = ctx.unique_name('sim2real-xsvc-tt-')

    _table(ctx, ddb, table)
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=1, MaxCapacity=2)
    ctx.on_cleanup(_teardown(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        'ObjectNotFoundException'))

    put = aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
        PolicyType='TargetTrackingScaling',
        TargetTrackingScalingPolicyConfiguration={
            'TargetValue': 70.0,
            'PredefinedMetricSpecification': {
                'PredefinedMetricType': 'DynamoDBReadCapacityUtilization'}})
    ctx.on_cleanup(_teardown(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        'ObjectNotFoundException'))
    policy_arn = put['PolicyARN']
    shape = _POLICY_ARN.fullmatch(policy_arn)
    assert shape and (shape['region'], shape['account'], shape['table'], shape['policy']) == (
        ctx.region, ctx.account, table, policy), (
        f'PolicyARN is not a scaling-policy ARN for this table and policy: {policy_arn!r}')
    partition = shape.group(1)

    returned = {a['AlarmName']: a['AlarmARN'] for a in put['Alarms']}
    assert len(returned) >= 2, f'the policy returned {len(returned)} alarm(s): {put["Alarms"]!r}'
    for name, arn in returned.items():
        want = f'arn:{partition}:cloudwatch:{ctx.region}:{ctx.account}:alarm:{name}'
        assert arn == want, f'alarm {name!r} came back with AlarmARN {arn!r}, expected {want!r}'

    live = _until(lambda: _cw_alarms(cw, returned), lambda got: set(got) == set(returned),
                  budget_s=60, what='the returned alarms appearing in CloudWatch')
    for name, alarm in live.items():
        assert alarm['AlarmArn'] == returned[name], (
            f'CloudWatch gives {name!r} the ARN {alarm["AlarmArn"]!r}; '
            f'PutScalingPolicy returned {returned[name]!r}')
        actions = alarm['AlarmActions']
        assert len(actions) == 1 and actions[0].startswith(f'{policy_arn}:'), (
            f'alarm {name!r} acts on {actions!r}, not on the policy that minted it')
        tagged = cw.list_tags_for_resource(ResourceARN=returned[name])
        assert tagged['Tags'] == [], (
            f'ListTagsForResource on the AlarmARN of {name!r} answered {tagged!r}, not an empty tag list')

    listed = aas.describe_scaling_policies(ServiceNamespace=_NS, ResourceId=resource_id,
                                           ScalableDimension=_DIM, PolicyNames=[policy])
    assert [p['PolicyARN'] for p in listed['ScalingPolicies']] == [policy_arn], (
        f'DescribeScalingPolicies listed {listed["ScalingPolicies"]!r}')
    described = {a['AlarmName']: a['AlarmARN'] for a in listed['ScalingPolicies'][0]['Alarms']}
    assert described == returned, (
        f'DescribeScalingPolicies lists alarms {described!r}; PutScalingPolicy returned {returned!r}')

    aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
                              ScalableDimension=_DIM)
    left = _until(lambda: _cw_alarms(cw, returned), lambda got: not got, budget_s=120,
                  what='the minted alarms leaving CloudWatch after DeleteScalingPolicy')
    assert left == {}, f'alarms outlived their policy: {sorted(left)!r}'
    gone_arn = sorted(returned.values())[0]
    refused = _refusal(lambda: cw.list_tags_for_resource(ResourceARN=gone_arn))
    assert refused == ('ResourceNotFoundException', ''), (
        f'ListTagsForResource on a deleted minted alarm answered {refused!r}')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
