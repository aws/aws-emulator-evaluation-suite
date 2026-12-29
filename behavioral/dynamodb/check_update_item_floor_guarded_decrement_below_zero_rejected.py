"""update-item-floor-guarded-decrement-below-zero-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-floor-guarded-decrement-below-zero-rejected'
GROUP = 'conditional-writes'
SERVICES = ['dynamodb']

_GONE = 'ResourceNotFoundException'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise

    return run_undo


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 90}
    )


def _refused(fn):
    """The ClientError ``fn`` raises; a success raises AssertionError quoting what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc
    raise AssertionError(f'expected a refused write, but the call succeeded: {answer!r}')


def _stored(ddb, table: str, key: dict) -> dict:
    return ddb.get_item(TableName=table, Key=key, ConsistentRead=True).get('Item', {})


@tags('axis:rejection', 'cap:c2', 'concern:data-plane', 'concern:negative-classes',
      'dp:api', 'plane:data')
def run(ctx) -> None:
    """A decrement guarded by `stock >= :n` succeeds down to exactly zero and is refused below it
    with ConditionalCheckFailedException, leaving the counter as it was; ALL_OLD returns it.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/WorkingWithItems.html
    """
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-floor-')
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'sku', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'sku', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda t=table: _drop_table(ddb, t), _GONE))
    ddb.get_waiter('table_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90}
    )

    key = {'sku': {'S': 'widget'}}
    ddb.put_item(TableName=table, Item={**key, 'stock': {'N': '5'}, 'shelf': {'S': 'a1'}})

    # ADD with a negative operand, gated on the stock covering the amount taken.
    def take_by_add(amount: int, **extra):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression='ADD stock :delta',
            ConditionExpression='stock >= :need',
            ExpressionAttributeValues={':delta': {'N': str(-amount)}, ':need': {'N': str(amount)}},
            ReturnValues='UPDATED_NEW', **extra,
        )

    first = take_by_add(3)
    assert first.get('Attributes') == {'stock': {'N': '2'}}, (
        f'taking 3 of 5 should leave stock 2 in UPDATED_NEW, got {first.get("Attributes")!r}'
    )

    over = _refused(lambda: take_by_add(3, ReturnValuesOnConditionCheckFailure='ALL_OLD'))
    got = (over.response['Error']['Code'], over.response['Error']['Message'])
    assert got == ('ConditionalCheckFailedException', 'The conditional request failed'), (
        f'taking 3 of 2 should fail its condition, got {got!r}'
    )
    expected_old = {**key, 'stock': {'N': '2'}, 'shelf': {'S': 'a1'}}
    assert over.response.get('Item') == expected_old, (
        f'ALL_OLD should return the unchanged item {expected_old!r}, got {over.response.get("Item")!r}'
    )
    after_refusal = _stored(ddb, table, key)
    assert after_refusal == expected_old, (
        f'a refused decrement must leave the item as {expected_old!r}, read {after_refusal!r}'
    )

    # SET arithmetic form: taking exactly what is left meets the inclusive floor.
    def take_by_set(amount: int):
        return ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression='SET stock = stock - :n',
            ConditionExpression='stock >= :n',
            ExpressionAttributeValues={':n': {'N': str(amount)}},
            ReturnValues='UPDATED_NEW',
        )

    drained = take_by_set(2)
    assert drained.get('Attributes') == {'stock': {'N': '0'}}, (
        f'taking the last 2 should leave stock 0 in UPDATED_NEW, got {drained.get("Attributes")!r}'
    )

    empty = _refused(lambda: take_by_set(1))
    got = (empty.response['Error']['Code'], empty.response['Error']['Message'])
    assert got == ('ConditionalCheckFailedException', 'The conditional request failed'), (
        f'taking 1 of 0 should fail its condition, got {got!r}'
    )
    assert 'Item' not in empty.response, (
        f'without ReturnValuesOnConditionCheckFailure the refusal carries no item, '
        f'got {empty.response.get("Item")!r}'
    )

    final = _stored(ddb, table, key)
    assert final == {**key, 'stock': {'N': '0'}, 'shelf': {'S': 'a1'}}, (
        f'the counter should rest at 0 and never go negative, read {final!r}'
    )


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
