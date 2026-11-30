"""batch-get-item-with-no-read-capacity-for-any-key-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-get-item-with-no-read-capacity-for-any-key-rejected'
GROUP = 'throughput'
SERVICES = ['dynamodb']

# Three ~120 KB items: one strongly consistent batch read of all three costs about 90 read units.
_FILL = 'g' * (120 * 1024)
_KEYS = ['alpha', 'bravo', 'charlie']
_CEILING = 25
# A key-only item whose strongly consistent read costs one unit, within the provisioned rate.
_SMALL = 'tiny'
_TEXT = ('The level of configured provisioned throughput for the table was exceeded. '
         'Consider increasing your provisioning level with the UpdateTable API.')


def _remove(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
    ddb.get_waiter('table_not_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _new_table(ctx, ddb, kind: str, units: int | None) -> str:
    table = ctx.unique_name(f'sim2real-bgcap-{kind}-')
    if units:
        billing = {'ProvisionedThroughput': {'ReadCapacityUnits': units,
                                             'WriteCapacityUnits': units}}
    else:
        billing = {'BillingMode': 'PAY_PER_REQUEST'}
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'k', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'k', 'KeyType': 'HASH'}],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
        **billing,
    )
    ctx.on_cleanup(lambda t=table: _remove(ddb, t))
    ddb.get_waiter('table_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    ddb.put_item(TableName=table, Item={'k': {'S': _SMALL}})
    for k in _KEYS:
        ddb.put_item(TableName=table, Item={'k': {'S': k}, 'fill': {'S': _FILL}})
    return table


def _request(table: str) -> dict:
    return {table: {'Keys': [{'k': {'S': k}} for k in _KEYS], 'ConsistentRead': True}}


@tags('axis:rejection', 'cap:c2', 'concern:data-plane', 'concern:negative-classes',
      'dp:api', 'plane:data')
def run(ctx) -> None:
    """When a 1-RCU table has read capacity for none of a batch's keys, BatchGetItem raises
    ProvisionedThroughputExceededException with a table read reason instead of a 200.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchGetItem.html
    """
    # A single attempt per call keeps the SDK from retrying the refusal.
    bare = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1}))
    ddb = ctx.client('dynamodb')

    tight = _new_table(ctx, ddb, 'onercu', 1)
    open_ = _new_table(ctx, ddb, 'ondemand', None)
    tight_arn = ddb.describe_table(TableName=tight)['Table']['TableArn']

    # Before any heavy read, a one-unit batch read is served by the 1-RCU table.
    probe = bare.batch_get_item(
        RequestItems={tight: {'Keys': [{'k': {'S': _SMALL}}], 'ConsistentRead': True}})
    seen = [i['k']['S'] for i in probe['Responses'][tight]]
    assert seen == [_SMALL] and not probe.get('UnprocessedKeys'), (
        f'a one-unit batch read of the 1-RCU table returned {seen!r} with unprocessed '
        f'{probe.get("UnprocessedKeys")!r}'
    )

    answered = 0
    failure = None
    for _ in range(_CEILING):
        try:
            out = bare.batch_get_item(RequestItems=_request(tight))
        except ClientError as exc:
            failure = exc.response
            break
        pending = out.get('UnprocessedKeys', {}).get(tight, {}).get('Keys', [])
        returned = out['Responses'][tight]
        assert len(pending) < len(_KEYS), (
            f'a 200 left all {len(_KEYS)!r} keys unprocessed; with no key readable the call '
            f'must raise instead'
        )
        assert len(returned) + len(pending) == len(_KEYS), (
            f'{len(returned)!r} items returned plus {len(pending)!r} unprocessed keys do not '
            f'account for the {len(_KEYS)!r} requested'
        )
        answered += 1
    assert failure is not None, (
        f'{_CEILING!r} strongly consistent ~90-unit batch reads were all at least partly served '
        f'by a table provisioned at 1 RCU; read capacity was never enforced'
    )
    assert (failure['Error']['Code'], failure['Error']['Message']) == (
        'ProvisionedThroughputExceededException', _TEXT), (
        f'after {answered!r} answered batches the refusal was {failure["Error"]!r}'
    )
    cause = failure.get('ThrottlingReasons')
    assert cause == [{'reason': 'TableReadProvisionedThroughputExceeded',
                      'resource': tight_arn}], (
        f'ThrottlingReasons was {cause!r}; expected one table-read reason naming the table'
    )

    # The identical batch against an on-demand table returns every item.
    full = bare.batch_get_item(RequestItems=_request(open_))
    names = sorted(i['k']['S'] for i in full['Responses'][open_])
    assert names == _KEYS and not full.get('UnprocessedKeys'), (
        f'the on-demand table returned {names!r} with unprocessed {full.get("UnprocessedKeys")!r}'
    )


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
