"""update-item-delete-action-subtracts-members-from-binary-set."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-delete-action-subtracts-members-from-binary-set'
GROUP = 'expressions'
SERVICES = ['dynamodb']


def _wait_cfg(ctx) -> dict:
    """Bounded waiter settings derived from the remaining budget with a floor."""
    remaining = max(0.0, (ctx.time_left() or 300.0) - 60.0)
    return {'Delay': 2, 'MaxAttempts': max(5, int(remaining // 2))}


def _remove_table(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
        return
    ddb.get_waiter('table_not_exists').wait(TableName=name, WaiterConfig=_wait_cfg(ctx))


def _members(item: dict) -> set[bytes]:
    return set(item['payloads']['BS'])


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE with a binary-set operand removes exactly the listed members (a non-member is ignored)
    and keeps the rest; the same action with a scalar binary operand is refused and changes nothing.
    """
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-bsdel-')
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'k', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'k', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda name=table: _remove_table(ctx, ddb, name))
    ddb.get_waiter('table_exists').wait(TableName=table, WaiterConfig=_wait_cfg(ctx))

    key = {'k': {'S': 'bin-set-row'}}
    first, second, third = b'\x00\x01', b'\x7f', b'\xc3\xa9\x00'
    absent = b'\x55\x55'
    ddb.put_item(TableName=table, Item={**key, 'payloads': {'BS': [first, second, third]}})

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression='DELETE payloads :gone',
        ExpressionAttributeValues={':gone': {'BS': [second, absent]}},
    )
    after = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert _members(after) == {first, third}, (
        f'DELETE of one member and one non-member left {sorted(_members(after))!r}, '
        f'expected {sorted({first, third})!r}'
    )

    try:
        accepted = ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression='DELETE payloads :gone',
            ExpressionAttributeValues={':gone': {'B': first}},
        )
    except ClientError as exc:
        got = (exc.response['Error']['Code'], exc.response['Error']['Message'])
    else:
        raise AssertionError(f'DELETE with a scalar binary operand was accepted: {accepted!r}')
    want = (
        'ValidationException',
        '1 validation error detected: Invalid UpdateExpression: Incorrect operand type for '
        'operator or function; operator: DELETE, operand type: Binary, '
        'typeSet: ALLOWED_FOR_DELETE_OPERAND',
    )
    assert got == want, f'DELETE with a scalar binary operand answered {got!r}, expected {want!r}'

    unchanged = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert _members(unchanged) == {first, third}, (
        f'a refused DELETE changed the binary set to {sorted(_members(unchanged))!r}'
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
