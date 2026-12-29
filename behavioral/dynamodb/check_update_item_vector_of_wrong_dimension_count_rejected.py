"""update-item-vector-of-wrong-dimension-count-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-vector-of-wrong-dimension-count-rejected'
GROUP = 'vector'
SERVICES = ['dynamodb']

_DIMS = 3
_INDEX = 'emb-euclid'


def _numbers(*values: str) -> dict:
    return {'L': [{'N': v} for v in values]}


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message')
    raise AssertionError(f'expected the update to be refused, but it succeeded: {out!r}')


def _drop_table(ddb, name: str) -> None:
    """Delete the table and wait until it is gone."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 120}
    )


def _until_ready(ctx, ddb, name: str) -> None:
    """Poll until the table and its vector index are both ACTIVE."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, left - 90.0)
    while True:
        table = ddb.describe_table(TableName=name)['Table']
        statuses = [i.get('IndexStatus') for i in table.get('VectorIndexes') or []]
        if table['TableStatus'] == 'ACTIVE' and statuses == ['ACTIVE']:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f'table {table["TableStatus"]!r}, vector index {statuses!r}')
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateItem refuses with ValidationException a SET, or a list_append, that leaves the indexed
    vector with a dimension count other than the index's; nothing in the refused update is applied,
    while the same update with the right count succeeds.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/VectorSearchWorkingWith.html
    """
    ddb = ctx.client('dynamodb')
    name = ctx.unique_name('sim2real-behav-ddb-vecdim-')
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        VectorIndexes=[{
            'IndexName': _INDEX,
            'VectorAttribute': {'AttributeName': 'emb'},
            'Dimensions': _DIMS,
            'DistanceFunction': 'EUCLIDEAN',
            'Projection': {'ProjectionType': 'KEYS_ONLY'},
        }],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    _until_ready(ctx, ddb, name)

    key = {'pk': {'S': 'doc'}}
    original = {**key, 'emb': _numbers('1', '2', '3'), 'rev': {'N': '1'}}
    ddb.put_item(TableName=name, Item=original)

    def _read():
        return ddb.get_item(TableName=name, Key=key, ConsistentRead=True).get('Item')

    short = _numbers('4', '5')
    got = _refusal(lambda: ddb.update_item(
        TableName=name, Key=key, UpdateExpression='SET emb = :v, rev = :r',
        ExpressionAttributeValues={':v': short, ':r': {'N': '2'}},
    ))
    expected = ('ValidationException',
                'One or more parameter values were invalid. Invalid size for parameter emb, '
                f'Expected: {_DIMS}, Actual: 2 IndexName: {_INDEX}')
    assert got == expected, f'a 2-element vector SET gave {got!r}, expected {expected!r}'
    assert _read() == original, f'the refused SET changed the item: {_read()!r}'

    long = _numbers('4', '5', '6', '7')
    got = _refusal(lambda: ddb.update_item(
        TableName=name, Key=key, UpdateExpression='SET emb = :v, rev = :r',
        ExpressionAttributeValues={':v': long, ':r': {'N': '2'}},
    ))
    expected = ('ValidationException',
                'One or more parameter values were invalid. Invalid size for parameter emb, '
                f'Expected: {_DIMS}, Actual: {_DIMS + 1} IndexName: {_INDEX}')
    assert got == expected, f'a {_DIMS + 1}-element vector SET gave {got!r}, expected {expected!r}'
    after_long = _read()
    assert after_long == original, f'the refused long SET changed the item: {after_long!r}'

    got = _refusal(lambda: ddb.update_item(
        TableName=name, Key=key, UpdateExpression='SET emb = list_append(emb, :more), rev = :r',
        ExpressionAttributeValues={':more': _numbers('9'), ':r': {'N': '3'}},
    ))
    # A vector made too long by the expression itself, not by a sent value, is refused with a
    # generic schema message rather than the per-parameter size message.
    expected = ('ValidationException', 'Schema violation')
    assert got == expected, f'a list_append to {_DIMS + 1} elements gave {got!r}, expected {expected!r}'
    after_append = _read()
    assert after_append == original, f'the refused list_append changed the item: {after_append!r}'

    right = _numbers('4', '5', '6')
    ddb.update_item(
        TableName=name, Key=key, UpdateExpression='SET emb = :v, rev = :r',
        ExpressionAttributeValues={':v': right, ':r': {'N': '2'}},
    )
    stored = _read()
    assert stored == {**key, 'emb': right, 'rev': {'N': '2'}}, (
        f'the {_DIMS}-element update did not land as sent: {stored!r}'
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
