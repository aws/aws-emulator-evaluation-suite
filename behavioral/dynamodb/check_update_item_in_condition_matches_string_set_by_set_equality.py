"""update-item-in-condition-matches-string-set-by-set-equality."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-in-condition-matches-string-set-by-set-equality'
GROUP = 'expressions'
SERVICES = ['dynamodb']


def _poll_settings(ctx) -> dict:
    """Waiter delay and attempts that fit inside what is left of the budget."""
    usable = max(0.0, (ctx.time_left() or 300.0) - 60.0)
    return {'Delay': 2, 'MaxAttempts': max(5, int(usable // 2))}


def _table_gone(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'ResourceNotFoundException':
            return
        raise
    ddb.get_waiter('table_not_exists').wait(TableName=name, WaiterConfig=_poll_settings(ctx))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """IN against a string-set attribute holds when one listed set equals it regardless of order,
    so the update applies; a list holding only a subset and a superset fails the condition.
    """
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-ssin-')
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda tn=table: _table_gone(ctx, ddb, tn))
    ddb.get_waiter('table_exists').wait(TableName=table, WaiterConfig=_poll_settings(ctx))

    key = {'pk': {'S': 'palette'}}
    ddb.put_item(TableName=table, Item={**key, 'hues': {'SS': ['teal', 'amber']}, 'n': {'N': '0'}})

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression='SET n = :one',
        ConditionExpression='hues IN (:a, :b)',
        ExpressionAttributeValues={
            ':one': {'N': '1'},
            ':a': {'SS': ['violet']},
            ':b': {'SS': ['amber', 'teal']},
        },
    )
    hit = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert hit['n'] == {'N': '1'}, (
        f'IN listing a set equal to the stored one did not let the update apply: n is {hit["n"]!r}'
    )

    try:
        accepted = ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression='SET n = :two',
            ConditionExpression='hues IN (:a, :b)',
            ExpressionAttributeValues={
                ':two': {'N': '2'},
                ':a': {'SS': ['teal']},
                ':b': {'SS': ['amber', 'teal', 'violet']},
            },
            ReturnValuesOnConditionCheckFailure='ALL_OLD',
        )
    except ClientError as exc:
        outcome = (exc.response['Error']['Code'], exc.response['Error']['Message'])
        old = exc.response.get('Item')
    else:
        raise AssertionError(f'IN over a subset and a superset was treated as a match: {accepted!r}')
    assert outcome == ('ConditionalCheckFailedException', 'The conditional request failed'), (
        f'IN over a subset and a superset answered {outcome!r}, expected the conditional check to fail'
    )
    assert old is not None and old['n'] == {'N': '1'}, (
        f'the failed condition returned {old!r} as the old item, expected n = 1'
    )
    assert set(old['hues']['SS']) == {'teal', 'amber'}, (
        f'the old item carried hues {old["hues"]!r}, expected teal and amber'
    )

    miss = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert miss['n'] == {'N': '1'}, f'a failed IN condition still changed n to {miss["n"]!r}'


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
