"""get-item-past-read-capacity-names-table-read-reason-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'get-item-past-read-capacity-names-table-read-reason-rejected'
GROUP = 'throughput'
SERVICES = ['dynamodb']

# A strongly consistent read of this item costs about 95 read units, so a 1-RCU table and its
# burst run out after a few reads; the cap bounds the burst and the loop stops at the refusal.
_BODY = 'r' * (380 * 1024)
_MAX_READS = 25
_SAID = ('The level of configured provisioned throughput for the table was exceeded. '
         'Consider increasing your provisioning level with the UpdateTable API.')


def _drop(ddb, table: str) -> None:
    """Delete the table; return once it is no longer described."""
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
    ddb.get_waiter('table_not_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _table(ctx, ddb, tag: str, throughput: dict | None) -> str:
    table = ctx.unique_name(f'sim2real-rdcap-{tag}-')
    extra = ({'ProvisionedThroughput': throughput} if throughput
             else {'BillingMode': 'PAY_PER_REQUEST'})
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'id', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'id', 'KeyType': 'HASH'}],
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
        **extra,
    )
    ctx.on_cleanup(lambda t=table: _drop(ddb, t))
    ddb.get_waiter('table_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    return table


@tags('axis:rejection', 'cap:c2', 'concern:data-plane', 'concern:negative-classes',
      'dp:api', 'plane:data')
def run(ctx) -> None:
    """Strongly consistent GetItem calls past a 1-RCU table's read capacity are refused with
    ProvisionedThroughputExceededException whose ThrottlingReasons names a table read limit.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_ThrottlingReason.html
    """
    # One attempt per call, so the SDK does not retry the refusal away.
    once = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1}))
    ddb = ctx.client('dynamodb')

    small = _table(ctx, ddb, 'onercu', {'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1})
    roomy = _table(ctx, ddb, 'ondemand', None)
    small_arn = ddb.describe_table(TableName=small)['Table']['TableArn']
    key = {'id': {'S': 'heavy'}}
    for table in (small, roomy):
        ddb.put_item(TableName=table, Item={**key, 'body': {'S': _BODY}})

    served = 0
    refusal = None
    for _ in range(_MAX_READS):
        try:
            got = once.get_item(TableName=small, Key=key, ConsistentRead=True)
        except ClientError as exc:
            refusal = exc.response
            break
        body = got.get('Item', {}).get('body', {}).get('S')
        assert body == _BODY, (
            f'read {served!r} returned a body of length {len(body or "")!r}, not the '
            f'{len(_BODY)!r} characters written'
        )
        served += 1
    assert refusal is not None, (
        f'all {_MAX_READS!r} strongly consistent ~95-unit reads were served by a table '
        f'provisioned at 1 RCU; its read capacity was never enforced'
    )
    assert (refusal['Error']['Code'], refusal['Error']['Message']) == (
        'ProvisionedThroughputExceededException', _SAID), (
        f'after {served!r} served reads the refusal was {refusal["Error"]!r}'
    )
    why = refusal.get('ThrottlingReasons')
    assert why == [{'reason': 'TableReadProvisionedThroughputExceeded',
                    'resource': small_arn}], (
        f'ThrottlingReasons was {why!r}; expected one table-read reason naming the table'
    )

    # The same read on an on-demand table holding the same item is served.
    twin = once.get_item(TableName=roomy, Key=key, ConsistentRead=True)
    twin_body = twin.get('Item', {}).get('body', {}).get('S')
    assert twin_body == _BODY, (
        f'the on-demand table returned a body of length {len(twin_body or "")!r}'
    )


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
