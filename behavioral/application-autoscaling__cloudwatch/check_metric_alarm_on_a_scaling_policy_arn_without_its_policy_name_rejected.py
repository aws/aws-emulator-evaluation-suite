"""metric-alarm-on-a-scaling-policy-arn-without-its-policy-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'metric-alarm-on-a-scaling-policy-arn-without-its-policy-name-rejected'
GROUP = 'alarm-actions'
SERVICES = ['application-autoscaling', 'cloudwatch']

_NS = 'dynamodb'
_DIM = 'dynamodb:table:WriteCapacityUnits'
_POLICY_ARN = re.compile(
    r'arn:aws[a-z-]*:autoscaling:(?P<region>[a-z0-9-]+):(?P<account>\d{12}):scalingPolicy:'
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response['Error'].get('Code'), exc.response['Error'].get('Message')
    raise AssertionError(f'the call was expected to be refused but returned {got!r}')


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter('table_not_exists').wait(TableName=name,
                                            WaiterConfig={'Delay': 2, 'MaxAttempts': 20})


def _alarms(cw, names):
    """Name -> metric alarm for each of ``names`` CloudWatch holds."""
    held = {}
    for page in cw.get_paginator('describe_alarms').paginate(AlarmNames=list(names),
                                                             AlarmTypes=['MetricAlarm']):
        held.update({a['AlarmName']: a for a in page['MetricAlarms']})
    return held


def _alarm(cw, name, table, action):
    cw.put_metric_alarm(
        AlarmName=name, Namespace='AWS/DynamoDB', MetricName='ConsumedWriteCapacityUnits',
        Dimensions=[{'Name': 'TableName', 'Value': table}], Statistic='Sum', Period=60,
        EvaluationPeriods=1, Threshold=1000.0, ComparisonOperator='GreaterThanThreshold',
        AlarmActions=[action], Tags=[{'Key': 'sim2real', 'Value': CHECK}])


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """CloudWatch takes the PolicyARN Application Auto Scaling returned as an alarm action, and
    refuses the same ARN cut before its policyName part, naming the relative id it could not
    parse; only the alarm on the full ARN is stored."""
    ddb = ctx.client('dynamodb')
    aas = ctx.client('application-autoscaling')
    cw = ctx.client('cloudwatch')
    table = ctx.unique_name('sim2real-xsvc-aas-act-')
    resource_id = f'table/{table}'
    policy = ctx.unique_name('sim2real-xsvc-tt-')
    good_alarm = ctx.unique_name('sim2real-xsvc-al-ok-')
    bad_alarm = ctx.unique_name('sim2real-xsvc-al-cut-')

    ddb.create_table(
        TableName=table, BillingMode='PROVISIONED',
        AttributeDefinitions=[{'AttributeName': 'k', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'k', 'KeyType': 'HASH'}],
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), 'ResourceNotFoundException'))
    ddb.get_waiter('table_exists').wait(TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})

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
                'PredefinedMetricType': 'DynamoDBWriteCapacityUtilization'}})
    ctx.on_cleanup(_teardown(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM),
        'ObjectNotFoundException'))
    real_arn = put['PolicyARN']
    shape = _POLICY_ARN.fullmatch(real_arn)
    assert shape and (shape['region'], shape['account'], shape['table'], shape['policy']) == (
        ctx.region, ctx.account, table, policy), f'PolicyARN has an unexpected form: {real_arn!r}'
    cut_arn = real_arn[:real_arn.index(':policyName/')]
    relative = cut_arn.split(':', 5)[5]

    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[good_alarm, bad_alarm]),
                             'ResourceNotFound'))
    _alarm(cw, good_alarm, table, real_arn)
    refused = _refusal(lambda: _alarm(cw, bad_alarm, table, cut_arn))
    assert refused == ('ValidationError', (
        f'The vendor "autoscaling" cannot be used with relative id {relative}. Allowed relative '
        'IDs must be in the formatscalingPolicy:policy-id:autoScalingGroupName/'
        'group-friendly-name:policyName/policy-friendly-name')), (
        f'an alarm acting on the policy ARN without its policyName was answered {refused!r}')

    deadline = time.monotonic() + 60
    held = _alarms(cw, [good_alarm, bad_alarm])
    while good_alarm not in held and time.monotonic() < deadline:
        time.sleep(2)
        held = _alarms(cw, [good_alarm, bad_alarm])
    assert set(held) == {good_alarm}, (
        f'CloudWatch holds {sorted(held)!r}; only the alarm on the full policy ARN should exist')
    assert held[good_alarm]['AlarmActions'] == [real_arn], (
        f'the stored alarm acts on {held[good_alarm]["AlarmActions"]!r}, not the policy ARN')

if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
