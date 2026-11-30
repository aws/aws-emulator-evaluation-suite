"""update-item-delete-action-removes-number-set-members-by-numeric-value."""
from __future__ import annotations

from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-delete-action-removes-number-set-members-by-numeric-value'
GROUP = 'expressions'
SERVICES = ['dynamodb']


def _budgeted_wait(ctx) -> dict:
    """Waiter configuration bounded by the check's remaining time, with a floor of five tries."""
    spare = max(0.0, (ctx.time_left() or 300.0) - 60.0)
    return {'Delay': 2, 'MaxAttempts': max(5, int(spare // 2))}


def _delete_table(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
        return
    ddb.get_waiter('table_not_exists').wait(TableName=name, WaiterConfig=_budgeted_wait(ctx))


def _numbers(item: dict) -> set[Decimal]:
    return {Decimal(v) for v in item['scores']['NS']}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """DELETE with a number-set operand removes members equal by numeric value, whatever their
    spelling, and keeps the rest; a string-set operand against the number set is refused.
    """
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-nsdel-')
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'rid', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'rid', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda tname=table: _delete_table(ctx, ddb, tname))
    ddb.get_waiter('table_exists').wait(TableName=table, WaiterConfig=_budgeted_wait(ctx))

    key = {'rid': {'S': 'scoreboard'}}
    ddb.put_item(TableName=table, Item={**key, 'scores': {'NS': ['3', '7.25', '-40', '1E2']}})

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression='DELETE scores :drop',
        ExpressionAttributeValues={':drop': {'NS': ['3.0', '7.250', '100', '8']}},
    )
    left = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert _numbers(left) == {Decimal('-40')}, (
        f'DELETE of 3.0, 7.250, 100 and the non-member 8 left {sorted(_numbers(left))!r}, '
        'expected only -40'
    )

    try:
        accepted = ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression='DELETE scores :drop',
            ExpressionAttributeValues={':drop': {'SS': ['-40']}},
        )
    except ClientError as exc:
        answer = (exc.response['Error']['Code'], exc.response['Error']['Message'])
    else:
        raise AssertionError(f'DELETE of a string set from a number set was accepted: {accepted!r}')
    expected = (
        'ValidationException',
        'An operand in the update expression has an incorrect data type',
    )
    assert answer == expected, (
        f'DELETE of a string set from a number set answered {answer!r}, expected {expected!r}'
    )

    kept = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert _numbers(kept) == {Decimal('-40')}, (
        f'a refused DELETE changed the number set to {sorted(_numbers(kept))!r}'
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
