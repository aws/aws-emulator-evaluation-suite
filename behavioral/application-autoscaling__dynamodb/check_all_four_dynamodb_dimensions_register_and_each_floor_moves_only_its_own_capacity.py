"""all-four-dynamodb-dimensions-register-and-each-floor-moves-only-its-own-capacity."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'all-four-dynamodb-dimensions-register-and-each-floor-moves-only-its-own-capacity'
GROUP = 'dynamodb-dimensions'
SERVICES = ['application-autoscaling', 'dynamodb']

_NS = 'dynamodb'
_RAISED_FLOOR = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    """Delete the table once it leaves UPDATING, then wait until it is gone."""
    for attempt in range(6):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response['Error']['Code']
            if code == 'ResourceNotFoundException':
                return
            if code != 'ResourceInUseException' or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 4))
    # Bounded inside the cleanup budget.
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 18})


def _throughputs(ddb, table: str) -> dict:
    """Live provisioned capacity per (resource kind, unit), plus every status on the table."""
    desc = ddb.describe_table(TableName=table)['Table']
    gsi = desc['GlobalSecondaryIndexes'][0]
    return {
        'table-read': desc['ProvisionedThroughput']['ReadCapacityUnits'],
        'table-write': desc['ProvisionedThroughput']['WriteCapacityUnits'],
        'index-read': gsi['ProvisionedThroughput']['ReadCapacityUnits'],
        'index-write': gsi['ProvisionedThroughput']['WriteCapacityUnits'],
        'status': (desc['TableStatus'], gsi['IndexStatus']),
    }


def _targets(aas, resource_ids: list[str]) -> list[dict]:
    pages = aas.get_paginator('describe_scalable_targets').paginate(
        ServiceNamespace=_NS, ResourceIds=resource_ids)
    return [t for page in pages for t in page['ScalableTargets']]


def _wait_for(read, done, what: str, ctx, cap: float = 600.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    left = ctx.time_left()
    budget = cap if left is None else max(5.0, min(cap, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f'{what} not reached within {budget:.0f}s; last read {value!r}')
        time.sleep(2)


@tags('axis:happy-path', 'cap:c1', 'cap:c4', 'concern:representation', 'plane:control')
def run(ctx) -> None:
    """The dynamodb namespace registers table and index read and write dimensions side by side;
    a floor raised on one dimension moves that one live capacity and leaves the other three.

    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/services-that-can-integrate-dynamodb.html
    """
    aas = ctx.client('application-autoscaling')
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-aas-dims-')
    index = 'by-sort'

    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'},
                              {'AttributeName': 'sk', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        GlobalSecondaryIndexes=[{
            'IndexName': index,
            'KeySchema': [{'AttributeName': 'sk', 'KeyType': 'HASH'}],
            'Projection': {'ProjectionType': 'KEYS_ONLY'},
            'ProvisionedThroughput': {'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        }],
        BillingMode='PROVISIONED',
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ddb, t))
    ddb.get_waiter('table_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})

    table_id = f'table/{table}'
    index_id = f'table/{table}/index/{index}'
    # (resource ID, dimension) -> (live-capacity key, unit word in the activity description).
    dims = {
        (table_id, 'dynamodb:table:ReadCapacityUnits'): ('table-read', 'read'),
        (table_id, 'dynamodb:table:WriteCapacityUnits'): ('table-write', 'write'),
        (index_id, 'dynamodb:index:ReadCapacityUnits'): ('index-read', 'read'),
        (index_id, 'dynamodb:index:WriteCapacityUnits'): ('index-write', 'write'),
    }
    arn_form = (rf'arn:[^:]+:application-autoscaling:{re.escape(ctx.region)}:{ctx.account}'
                r':scalable-target/[0-9a-z]+')
    arns = {}
    for resource_id, dimension in dims:
        out = aas.register_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=dimension,
            MinCapacity=1, MaxCapacity=3)
        ctx.on_cleanup(_teardown(
            lambda r=resource_id, d=dimension: aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=r, ScalableDimension=d),
            'ObjectNotFoundException'))
        arn = out['ScalableTargetARN']
        assert re.fullmatch(arn_form, arn), (
            f'registering {dimension} returned {arn!r}, not a scalable-target ARN in this '
            f'Region and account')
        arns[(resource_id, dimension)] = arn
    assert len(set(arns.values())) == 4, (
        f'four registrations returned {len(set(arns.values()))} distinct scalable target ARNs; '
        f'each (resource, dimension) pair is its own target')

    listed = _wait_for(lambda: _targets(aas, [table_id, index_id]),
                       lambda ts: len(ts) >= len(dims), 'all four targets listed', ctx, 60.0)
    got = {(t['ResourceId'], t['ScalableDimension']): (t['MinCapacity'], t['MaxCapacity'],
                                                       t['ScalableTargetARN'])
           for t in listed}
    expected = {key: (1, 3, arn) for key, arn in arns.items()}
    assert got == expected, f'the namespace lists {got!r}, expected {expected!r}'

    def activities(resource_id: str, dimension: str) -> list:
        return aas.describe_scaling_activities(
            ServiceNamespace=_NS, ResourceId=resource_id,
            ScalableDimension=dimension)['ScalingActivities']

    floors = {key: 1 for key in dims}
    for (resource_id, dimension), (live_key, unit) in dims.items():
        out = aas.register_scalable_target(
            ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=dimension,
            MinCapacity=_RAISED_FLOOR, MaxCapacity=3)
        assert out['ScalableTargetARN'] == arns[(resource_id, dimension)], (
            f'raising the {dimension} floor returned {out["ScalableTargetARN"]!r}, not the '
            f'ARN its first registration returned')
        floors[(resource_id, dimension)] = _RAISED_FLOOR
        want = {dims[key][0]: floor for key, floor in floors.items()}
        live = _wait_for(
            lambda: _throughputs(ddb, table),
            lambda v, k=live_key: v[k] == _RAISED_FLOOR and v['status'] == ('ACTIVE', 'ACTIVE'),
            f'{live_key} capacity {_RAISED_FLOOR} on an ACTIVE table and index', ctx)
        assert {k: live[k] for k in want} == want, (
            f'after raising only the {dimension} floor the live capacities are '
            f'{ {k: live[k] for k in want}!r}, expected {want!r}')

        acts = _wait_for(
            lambda r=resource_id, d=dimension: activities(r, d),
            lambda a: bool(a) and all(x['StatusCode'] == 'Successful' for x in a),
            f'a Successful {dimension} activity', ctx)
        assert [(a['Description'], a['Cause']) for a in acts] == [
            (f'Setting {unit} capacity units to {_RAISED_FLOOR}.',
             f'minimum capacity was set to {_RAISED_FLOOR}')], (
            f'{dimension} recorded {[(a["Description"], a["Cause"]) for a in acts]!r}')
        for key, floor in floors.items():
            if floor == 1:
                quiet = activities(*key)
                assert quiet == [], (
                    f'{key[1]} recorded activities while its floor stayed at the live '
                    f'capacity: {quiet!r}')

    # Each dimension is read again after the last raise: no late activity on any of them.
    final = {key[1]: [(a['Description'], a['StatusCode']) for a in activities(*key)]
             for key in dims}
    expected_final = {d: [(f'Setting {unit} capacity units to {_RAISED_FLOOR}.', 'Successful')]
                      for (_, d), (_, unit) in dims.items()}
    assert final == expected_final, (
        f'after all four raises the dimensions recorded {final!r}, expected {expected_final!r}')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
