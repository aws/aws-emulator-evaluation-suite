"""delete-scaling-policy-on-the-sibling-dimension-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-scaling-policy-on-the-sibling-dimension-rejected'
GROUP = 'scaling-policies'
SERVICES = ['application-autoscaling']

_NS = 'dynamodb'
_READ = 'dynamodb:table:ReadCapacityUnits'
_WRITE = 'dynamodb:table:WriteCapacityUnits'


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


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 120})


def _policies(aas, resource_id, dimension):
    return aas.describe_scaling_policies(ServiceNamespace=_NS, ResourceId=resource_id,
                                         ScalableDimension=dimension)['ScalingPolicies']


def _alarm_names(cw, names):
    found = []
    for page in cw.get_paginator('describe_alarms').paginate(AlarmNames=names):
        found.extend(a['AlarmName'] for a in page['MetricAlarms'])
    return sorted(found)


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'concern:representation',
      'plane:control')
def run(ctx) -> None:
    """DeleteScalingPolicy is keyed by its scalable dimension: the policy's name on the table's
    other registered dimension is ObjectNotFoundException and the policy keeps its alarms, while
    the same delete on the policy's own dimension removes the policy and the alarms it made.
    """
    ddb = ctx.client('dynamodb')
    aas = ctx.client('application-autoscaling')
    cw = ctx.client('cloudwatch')

    table = ctx.unique_name('sim2real-behav-aas-sibdel-')
    ddb.create_table(
        TableName=table, BillingMode='PROVISIONED',
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(_ignoring(lambda: _drop_table(ddb, table), 'ResourceNotFoundException'))
    ddb.get_waiter('table_exists').wait(TableName=table,
                                        WaiterConfig={'Delay': 2, 'MaxAttempts': 90})

    resource_id = f'table/{table}'
    for dimension in (_READ, _WRITE):
        aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                     ScalableDimension=dimension, MinCapacity=1, MaxCapacity=5,
                                     Tags={'sim2real': CHECK})
        ctx.on_cleanup(_ignoring(
            lambda d=dimension: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=d),
            'ObjectNotFoundException'))

    policy = ctx.unique_name('sim2real-behav-aas-sibdel-pol-')
    made = aas.put_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
        ScalableDimension=_READ, PolicyType='TargetTrackingScaling',
        TargetTrackingScalingPolicyConfiguration={
            'TargetValue': 70.0,
            'PredefinedMetricSpecification': {
                'PredefinedMetricType': 'DynamoDBReadCapacityUtilization'}})
    ctx.on_cleanup(_ignoring(
        lambda: aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS,
                                          ResourceId=resource_id, ScalableDimension=_READ),
        'ObjectNotFoundException'))
    alarms = sorted(a['AlarmName'] for a in made['Alarms'])
    assert alarms, f'the target tracking policy answered no alarms: {made!r}'
    assert _wait_for(lambda: _alarm_names(cw, alarms), lambda names: names == alarms,
                     timeout_s=60, what='the policy alarms to be readable') == alarms

    code, message = _refusal(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
        ScalableDimension=_WRITE))
    expected = ('ObjectNotFoundException',
                f'No scaling policy found for service namespace: {_NS}, resource ID: '
                f'{resource_id}, scalable dimension: {_WRITE}, policy name: {policy}')
    assert (code, message) == expected, (
        f'deleting the read policy by the write dimension answered {(code, message)!r}, '
        f'expected {expected!r}')

    kept = _policies(aas, resource_id, _READ)
    assert [p['PolicyName'] for p in kept] == [policy], (
        f'after the refused sibling delete the read dimension lists '
        f'{[p["PolicyName"] for p in kept]!r}, expected only {policy!r}')
    assert sorted(a['AlarmName'] for a in kept[0]['Alarms']) == alarms, (
        f'the kept policy now lists alarms {kept[0]["Alarms"]!r}, expected {alarms!r}')
    assert _policies(aas, resource_id, _WRITE) == [], (
        'the write dimension gained a policy from a refused delete')
    assert _alarm_names(cw, alarms) == alarms, 'a policy alarm vanished after the refused delete'

    aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS,
                              ResourceId=resource_id, ScalableDimension=_READ)
    _wait_for(lambda: _policies(aas, resource_id, _READ), lambda ps: ps == [], timeout_s=60,
              what='the policy to stop listing after its own delete')
    _wait_for(lambda: _alarm_names(cw, alarms), lambda names: names == [], timeout_s=120,
              what='the target tracking alarms to be deleted with their policy')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
