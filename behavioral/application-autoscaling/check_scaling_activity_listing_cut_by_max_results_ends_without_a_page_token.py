"""scaling-activity-listing-cut-by-max-results-ends-without-a-page-token."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'scaling-activity-listing-cut-by-max-results-ends-without-a-page-token'
GROUP = 'scaling-activities'
SERVICES = ['application-autoscaling', 'dynamodb']

_NS = 'dynamodb'
_READ = 'dynamodb:table:ReadCapacityUnits'
_UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')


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


def _await(ctx, probe, done, what, cap=240.0):
    """Poll ``probe`` until ``done`` holds on its answer; raise naming the last answer."""
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f'{what} not reached; last read {last!r}')
        time.sleep(2)


def _every_activity(aas, resource_id):
    found, token = [], None
    while True:
        extra = {'NextToken': token} if token else {}
        page = aas.describe_scaling_activities(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_READ, **extra)
        found.extend(page['ScalingActivities'])
        token = page.get('NextToken')
        if not token:
            return found


def _activity_ids(activities):
    """The listed ActivityIds, each asserted to be the UUID form the API reference shows."""
    ids = [a.get('ActivityId') for a in activities]
    odd = [i for i in ids if not (isinstance(i, str) and _UUID.fullmatch(i))]
    assert not odd, f'{len(odd)} of {len(ids)} listed ActivityIds are not UUIDs: {odd!r}'
    return ids


def _lift_floor(ctx, aas, ddb, table, resource_id, floor):
    """Register a higher minimum, then wait for its activity to end and the table to settle."""
    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_READ, MinCapacity=floor, MaxCapacity=4)
    cause = f'minimum capacity was set to {floor}'
    mine = _await(
        ctx, lambda: [a for a in _every_activity(aas, resource_id) if a['Cause'] == cause],
        lambda got: bool(got) and all(a['StatusCode'] not in ('Pending', 'InProgress')
                                      for a in got),
        f'an ended activity for {cause!r}')
    assert [a['StatusCode'] for a in mine] == ['Successful'], (
        f'raising the floor to {floor} left activities {mine!r}')
    _await(ctx, lambda: ddb.describe_table(TableName=table)['Table'],
           lambda t: t['TableStatus'] == 'ACTIVE'
           and t['ProvisionedThroughput']['ReadCapacityUnits'] == floor,
           f'an ACTIVE table at read capacity {floor}')


@tags('axis:happy-path', 'cap:c1', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """DescribeScalingActivities with a MaxResults below the target's activity count returns that
    many activities and no NextToken, while a MaxResults covering them returns them all.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DescribeScalingActivities.html
    """
    aas = ctx.client('application-autoscaling')
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-aas-page-')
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

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_READ, MinCapacity=1, MaxCapacity=4)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_READ),
        'ObjectNotFoundException'))

    for floor in (2, 3):
        _lift_floor(ctx, aas, ddb, table, resource_id, floor)

    full = _every_activity(aas, resource_id)
    ids = set(_activity_ids(full))
    causes = sorted(a['Cause'] for a in full)
    assert len(ids) == len(full) == 2 and causes == [
            'minimum capacity was set to 2', 'minimum capacity was set to 3'], (
        f'the target holds {len(full)} activities ({len(ids)} distinct ids) with causes '
        f'{causes!r}; two floor raises should leave exactly those two')

    cut = aas.describe_scaling_activities(ServiceNamespace=_NS, ResourceId=resource_id,
                                          ScalableDimension=_READ, MaxResults=1)
    cut_ids = _activity_ids(cut['ScalingActivities'])
    assert len(cut_ids) == 1 and set(cut_ids) <= ids, (
        f'MaxResults 1 returned {len(cut_ids)} activities, '
        f'{len(set(cut_ids) - ids)} of them not the target\'s; expected one of its two')
    assert 'NextToken' not in cut, (
        'MaxResults 1 over two activities returned a NextToken; the cut listing ends there')

    unfiltered = aas.describe_scaling_activities(ServiceNamespace=_NS, ResourceId=resource_id,
                                                 MaxResults=1)
    assert len(unfiltered['ScalingActivities']) == 1 and 'NextToken' not in unfiltered, (
        f'without a dimension filter MaxResults 1 returned '
        f'{len(unfiltered["ScalingActivities"])} activities with NextToken '
        f'{"present" if "NextToken" in unfiltered else "absent"}; expected one and absent')

    whole = aas.describe_scaling_activities(ServiceNamespace=_NS, ResourceId=resource_id,
                                            ScalableDimension=_READ, MaxResults=2)
    whole_ids = set(_activity_ids(whole['ScalingActivities']))
    assert whole_ids == ids and 'NextToken' not in whole, (
        f'MaxResults 2 returned {len(whole_ids)} of the {len(ids)} activities with NextToken '
        f'{"present" if "NextToken" in whole else "absent"}; expected both and absent')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
