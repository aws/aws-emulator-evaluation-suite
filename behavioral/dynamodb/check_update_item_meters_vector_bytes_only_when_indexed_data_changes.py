"""update-item-meters-vector-bytes-only-when-indexed-data-changes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-meters-vector-bytes-only-when-indexed-data-changes'
GROUP = 'vector'
SERVICES = ['dynamodb']

_DIMS = 4
_INDEX = 'emb-cosine'
_FLOOR_BYTES = 1024.0  # the documented minimum billable vector write


def _vector(*values: str) -> dict:
    return {'L': [{'N': v} for v in values]}


def _drop_table(ddb, name: str, budget_s: float) -> None:
    """Delete the table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': max(5, int(budget_s / 2))}
    )


def _until_indexed_table_ready(ctx, ddb, name: str) -> dict:
    """Poll DescribeTable until the table and its one vector index are ACTIVE."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, left - 90.0)
    while True:
        table = ddb.describe_table(TableName=name)['Table']
        indexes = table.get('VectorIndexes') or []
        if (table['TableStatus'] == 'ACTIVE' and len(indexes) == 1
                and indexes[0].get('IndexStatus') == 'ACTIVE'):
            return table
        if time.monotonic() > deadline:
            raise AssertionError(
                f'table status {table["TableStatus"]!r} with vector indexes '
                f'{[(i.get("IndexName"), i.get("IndexStatus")) for i in indexes]!r} never all ACTIVE'
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem with ReturnConsumedCapacity=INDEXES reports VectorWriteRequestBytes for a vector
    index only when the update changes the vector or a projected attribute of an indexed item;
    TOTAL omits the per-index map, and every metered and unmetered update still lands.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchMonitoring.html
    """
    ddb = ctx.client('dynamodb')
    name = ctx.unique_name('sim2real-behav-ddb-updvec-')

    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        VectorIndexes=[{
            'IndexName': _INDEX,
            'VectorAttribute': {'AttributeName': 'emb'},
            'Dimensions': _DIMS,
            'DistanceFunction': 'COSINE',
            'Projection': {'ProjectionType': 'INCLUDE', 'NonKeyAttributes': ['title']},
        }],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n, 240.0))
    _until_indexed_table_ready(ctx, ddb, name)

    key = {'pk': {'S': 'indexed'}}
    ddb.put_item(TableName=name, Item={
        **key, 'emb': _vector('0.5', '0.25', '0.125', '1'),
        'title': {'S': 'first title'}, 'note': {'S': 'first note'},
    })
    bare_key = {'pk': {'S': 'no-vector'}}
    ddb.put_item(TableName=name, Item={**bare_key, 'title': {'S': 'unindexed title'}})

    def _update(k, expression, values, consumed='INDEXES'):
        out = ddb.update_item(
            TableName=name, Key=k, UpdateExpression=expression,
            ExpressionAttributeValues=values, ReturnConsumedCapacity=consumed,
        )
        return out['ConsumedCapacity']

    new_vector = _vector('1', '0', '0.5', '0.75')
    cap = _update(key, 'SET emb = :v', {':v': new_vector})
    per_index = cap.get('VectorIndexes')
    assert per_index == {_INDEX: {'VectorWriteRequestBytes': _FLOOR_BYTES}}, (
        f'an UpdateItem that replaces the {_DIMS}-dimension vector should meter the floor of '
        f'{_FLOOR_BYTES} bytes against {_INDEX}; ConsumedCapacity.VectorIndexes was {per_index!r}'
    )

    cap = _update(key, 'SET note = :n', {':n': {'S': 'second note'}})
    assert _INDEX not in (cap.get('VectorIndexes') or {}), (
        f'an update of the unprojected attribute note must not meter {_INDEX}; '
        f'ConsumedCapacity was {cap!r}'
    )
    assert cap.get('CapacityUnits', 0) > 0, f'the table write itself was not metered: {cap!r}'

    cap = _update(key, 'SET title = :t', {':t': {'S': 'second title'}})
    per_index = cap.get('VectorIndexes')
    assert per_index == {_INDEX: {'VectorWriteRequestBytes': _FLOOR_BYTES}}, (
        f'an update of the projected attribute title should meter {_INDEX} at the floor; '
        f'ConsumedCapacity.VectorIndexes was {per_index!r}'
    )

    cap = _update(bare_key, 'SET title = :t', {':t': {'S': 'still unindexed'}})
    assert _INDEX not in (cap.get('VectorIndexes') or {}), (
        f'an item without the vector attribute is not in {_INDEX}, so updating its projected '
        f'attribute must not meter the index; ConsumedCapacity was {cap!r}'
    )

    last_vector = _vector('0', '1', '0', '0.5')
    cap = _update(key, 'SET emb = :v', {':v': last_vector}, consumed='TOTAL')
    assert 'VectorIndexes' not in cap, (
        f'ReturnConsumedCapacity=TOTAL must not break capacity down per vector index: {cap!r}'
    )
    assert cap.get('CapacityUnits', 0) > 0, f'TOTAL reported no table capacity: {cap!r}'

    stored = ddb.get_item(TableName=name, Key=key, ConsistentRead=True).get('Item')
    expected = {**key, 'emb': last_vector, 'title': {'S': 'second title'},
                'note': {'S': 'second note'}}
    assert stored == expected, f'the item after the updates is {stored!r}, expected {expected!r}'
    bare = ddb.get_item(TableName=name, Key=bare_key, ConsistentRead=True).get('Item')
    assert bare == {**bare_key, 'title': {'S': 'still unindexed'}}, (
        f'the unindexed item after its update is {bare!r}'
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
