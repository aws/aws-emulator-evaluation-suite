"""at-action-without-a-timezone-fires-on-the-utc-wall-clock."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'at-action-without-a-timezone-fires-on-the-utc-wall-clock'
GROUP = 'scheduled-actions'
SERVICES = ['application-autoscaling', 'dynamodb']

_NS = 'dynamodb'
_READ = 'dynamodb:table:ReadCapacityUnits'
_WRITE = 'dynamodb:table:WriteCapacityUnits'
_LEAD_S = 90
_BEHIND_UTC = 'Etc/GMT+12'


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise
    return run_undo


def _cap(ctx, wanted, margin):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - margin))


def _until(ctx, probe, done, what, wanted=420.0):
    """Poll ``probe`` until ``done`` holds on its answer; raise naming the last answer."""
    deadline = time.monotonic() + _cap(ctx, wanted, 90.0)
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f'{what} not observed; last read {last!r}')
        time.sleep(2)


def _triggered(aas, resource_id, dim, action):
    cause = f'scheduled action name {action} was triggered'
    acts = aas.describe_scaling_activities(ServiceNamespace=_NS, ResourceId=resource_id,
                                           ScalableDimension=dim)['ScalingActivities']
    return [a for a in acts if a['Cause'] == cause]


def _target(aas, resource_id, dim):
    found = aas.describe_scalable_targets(ServiceNamespace=_NS, ResourceIds=[resource_id],
                                          ScalableDimension=dim)['ScalableTargets']
    assert len(found) == 1, f'{dim} lists {len(found)} scalable targets for the table, expected 1'
    return found[0]


# timing:real-time — schedule: 60 s https://docs.aws.amazon.com/autoscaling/application/userguide/scheduled-scaling-policy-overview.html
@tags('axis:happy-path', 'cap:c4', 'concern:representation', 'plane:control', 'timing:real-time')
def run(ctx) -> None:
    """An at() scheduled action stored without a Timezone runs at that wall-clock time in UTC,
    while the same wall clock under Etc/GMT+12 on the other dimension has not run.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScheduledAction.html
    """
    aas = ctx.client('application-autoscaling')
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-aas-utc-')
    resource_id = f'table/{table}'

    ddb.create_table(
        TableName=table, AttributeDefinitions=[{'AttributeName': 'k', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'k', 'KeyType': 'HASH'}], BillingMode='PROVISIONED',
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             'ResourceNotFoundException'))
    ddb.get_waiter('table_exists').wait(TableName=table,
                                        WaiterConfig={'Delay': 2, 'MaxAttempts': 90})

    for dim in (_READ, _WRITE):
        aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                     ScalableDimension=dim, MinCapacity=1, MaxCapacity=4)
        ctx.on_cleanup(_teardown(
            lambda d=dim: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=d),
            'ObjectNotFoundException'))

    # The wall clock comes from the live UTC clock, a little ahead of now.
    fire = (datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(seconds=_LEAD_S)).replace(microsecond=0)
    wall = fire.strftime('%Y-%m-%dT%H:%M:%S')
    plain = ctx.unique_name('sim2real-aas-plain-')
    zoned = ctx.unique_name('sim2real-aas-zoned-')

    aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_READ,
                             ScheduledActionName=plain, Schedule=f'at({wall})',
                             ScalableTargetAction={'MinCapacity': 2})
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                            ScalableDimension=_READ, ScheduledActionName=plain),
        'ObjectNotFoundException'))
    aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                             ScalableDimension=_WRITE, ScheduledActionName=zoned,
                             Schedule=f'at({wall})', Timezone=_BEHIND_UTC,
                             ScalableTargetAction={'MinCapacity': 2})
    ctx.on_cleanup(_teardown(
        lambda: aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                            ScalableDimension=_WRITE, ScheduledActionName=zoned),
        'ObjectNotFoundException'))

    stored = _until(
        ctx, lambda: {a['ScheduledActionName']: a for a in aas.describe_scheduled_actions(
            ServiceNamespace=_NS, ResourceId=resource_id,
            ScheduledActionNames=[plain, zoned])['ScheduledActions']},
        lambda got: len(got) == 2, 'both scheduled actions listed', wanted=60.0)
    assert sorted(stored) == sorted([plain, zoned]), (
        f'describing both actions by name listed {len(stored)} of them, expected 2')
    assert stored[plain]['Schedule'] == f'at({wall})' and 'Timezone' not in stored[plain], (
        f'the action put without a Timezone reads Schedule {stored[plain]["Schedule"]!r} and '
        f'Timezone {stored[plain].get("Timezone")!r}; expected at({wall}) and no Timezone')
    assert stored[zoned].get('Timezone') == _BEHIND_UTC, (
        f'the zoned action reads Timezone {stored[zoned].get("Timezone")!r}, '
        f'expected {_BEHIND_UTC!r}')

    ran = _until(ctx, lambda: _triggered(aas, resource_id, _READ, plain),
                 lambda got: bool(got) and got[0]['StatusCode'] not in ('Pending', 'InProgress'),
                 f'an ended activity for the action set at {wall} UTC')
    assert [a['StatusCode'] for a in ran] == ['Successful'], (
        f'the action without a Timezone left activities {ran!r}; expected one Successful')
    assert ran[0]['StartTime'] >= fire, (
        f'the action set at {wall} UTC started at {ran[0]["StartTime"].isoformat()}, '
        'before that instant')

    raised = _until(ctx, lambda: ddb.describe_table(TableName=table)['Table'],
                    lambda t: t['TableStatus'] == 'ACTIVE'
                    and t['ProvisionedThroughput']['ReadCapacityUnits'] == 2,
                    'the table at read capacity 2')
    read_target = _target(aas, resource_id, _READ)
    assert read_target['MinCapacity'] == 2, (
        f'after its action ran the read target holds MinCapacity {read_target["MinCapacity"]!r}, '
        'expected 2')

    # Etc/GMT+12 is twelve hours behind UTC, so the same wall clock lies far ahead.
    deadline = time.monotonic() + 10.0
    early = []
    while not early and time.monotonic() < deadline:
        early = _triggered(aas, resource_id, _WRITE, zoned)
        time.sleep(2)
    assert early == [], (
        f'the action set at {wall} {_BEHIND_UTC} already ran: {early!r}')
    write_target = _target(aas, resource_id, _WRITE)
    assert write_target['MinCapacity'] == 1, (
        f'the write target holds MinCapacity {write_target["MinCapacity"]!r} before its action '
        'is due, expected 1')
    assert raised['ProvisionedThroughput']['WriteCapacityUnits'] == 1, (
        f'write capacity reads {raised["ProvisionedThroughput"]["WriteCapacityUnits"]!r}, '
        'expected 1 while its action is not yet due')
    pending = aas.describe_scheduled_actions(ServiceNamespace=_NS, ResourceId=resource_id,
                                             ScheduledActionNames=[zoned])['ScheduledActions']
    assert [a['ScheduledActionName'] for a in pending] == [zoned], (
        f'the zoned action that is not yet due lists as {len(pending)} actions, expected 1')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
