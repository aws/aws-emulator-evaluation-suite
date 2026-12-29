"""update-item-all-old-reflects-the-write-each-api-just-made."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-all-old-reflects-the-write-each-api-just-made'
GROUP = 'consistency'
SERVICES = ['dynamodb']


def _drop_table(ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 120}
    )


def _until_active(ctx, ddb, name: str) -> None:
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, left - 90.0)
    while ddb.describe_table(TableName=name)['Table']['TableStatus'] != 'ACTIVE':
        if time.monotonic() > deadline:
            raise AssertionError(f'table {name} never became ACTIVE')
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """The item UpdateItem returns with ReturnValues ALL_OLD is strongly consistent: right after a
    PutItem, BatchWriteItem, TransactWriteItems or PartiQL UPDATE it is exactly what that write left,
    and the ALL_NEW of each bump is exactly the item a consistent GetItem then reads.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_UpdateItem.html
    """
    ddb = ctx.client('dynamodb')
    name = ctx.unique_name('sim2real-behav-ddb-rvcons-')
    ddb.create_table(
        TableName=name,
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda n=name: _drop_table(ddb, n))
    _until_active(ctx, ddb, name)

    key = {'pk': {'S': 'doc'}}

    def _bump(writer: str, left_behind: dict) -> dict:
        """ADD 1 to seq; ALL_OLD must equal what ``writer`` just stored."""
        old = ddb.update_item(
            TableName=name, Key=key, UpdateExpression='ADD seq :one',
            ExpressionAttributeValues={':one': {'N': '1'}}, ReturnValues='ALL_OLD',
        ).get('Attributes')
        assert old == left_behind, (
            f'ALL_OLD right after the {writer} write was {old!r}, expected {left_behind!r}'
        )
        new = ddb.update_item(
            TableName=name, Key=key, UpdateExpression='SET touched = :w',
            ExpressionAttributeValues={':w': {'S': writer}}, ReturnValues='ALL_NEW',
        )['Attributes']
        read = ddb.get_item(TableName=name, Key=key, ConsistentRead=True).get('Item')
        assert new == read, f'ALL_NEW after the {writer} write was {new!r}, a consistent read {read!r}'
        seq = int(new['seq']['N'])
        assert new == {**left_behind, 'seq': {'N': str(seq)}, 'touched': {'S': writer}}, (
            f'ALL_NEW after the {writer} write was {new!r}'
        )
        return new

    put_item = {**key, 'seq': {'N': '10'}, 'source': {'S': 'put'}}
    ddb.put_item(TableName=name, Item=put_item)
    after_put = _bump('PutItem', put_item)
    assert after_put['seq'] == {'N': '11'}, f'seq after one ADD on 10 was {after_put["seq"]!r}'

    batch_item = {**key, 'seq': {'N': '20'}, 'source': {'S': 'batch'}}
    unprocessed = ddb.batch_write_item(
        RequestItems={name: [{'PutRequest': {'Item': batch_item}}]}
    ).get('UnprocessedItems')
    assert not unprocessed, f'a one-item BatchWriteItem left items unprocessed: {unprocessed!r}'
    after_batch = _bump('BatchWriteItem', batch_item)
    assert after_batch['seq'] == {'N': '21'}, f'seq after one ADD on 20 was {after_batch["seq"]!r}'

    ddb.transact_write_items(TransactItems=[{'Update': {
        'TableName': name, 'Key': key,
        'UpdateExpression': 'SET seq = :s, #src = :src REMOVE touched',
        'ExpressionAttributeNames': {'#src': 'source'},
        'ExpressionAttributeValues': {':s': {'N': '30'}, ':src': {'S': 'transact'}},
    }}])
    transact_item = {**key, 'seq': {'N': '30'}, 'source': {'S': 'transact'}}
    after_transact = _bump('TransactWriteItems', transact_item)
    assert after_transact['seq'] == {'N': '31'}, (
        f'seq after one ADD on 30 was {after_transact["seq"]!r}'
    )

    ddb.execute_statement(
        Statement=f'UPDATE "{name}" SET seq = ? SET "source" = ? REMOVE touched WHERE pk = ?',
        Parameters=[{'N': '40'}, {'S': 'partiql'}, {'S': 'doc'}],
    )
    partiql_item = {**key, 'seq': {'N': '40'}, 'source': {'S': 'partiql'}}
    after_partiql = _bump('ExecuteStatement', partiql_item)
    assert after_partiql['seq'] == {'N': '41'}, f'seq after one ADD on 40 was {after_partiql["seq"]!r}'


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
