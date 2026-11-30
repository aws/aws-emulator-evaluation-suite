"""batch-write-item-with-no-capacity-left-for-any-item-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-write-item-with-no-capacity-left-for-any-item-rejected'
GROUP = 'throughput'
SERVICES = ['dynamodb']

# Each item weighs about 350 write units, so a few batches drain a 1-WCU table and its burst.
_PAYLOAD = 'q' * (350 * 1024)
_PER_CALL = 3
_MAX_CALLS = 6
_REFUSAL = ('The level of configured provisioned throughput for the table was exceeded. '
            'Consider increasing your provisioning level with the UpdateTable API.')


def _gone(ddb, name: str) -> None:
    """Delete a table and wait until DescribeTable no longer finds it."""
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] != 'ResourceNotFoundException':
            raise
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _make_table(ctx, ddb, label: str, provisioned: bool) -> str:
    name = ctx.unique_name(f'sim2real-bwcap-{label}-')
    shape = {
        'TableName': name,
        'AttributeDefinitions': [{'AttributeName': 'pk', 'AttributeType': 'S'}],
        'KeySchema': [{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        'Tags': [{'Key': 'sim2real', 'Value': CHECK}],
    }
    if provisioned:
        shape['ProvisionedThroughput'] = {'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1}
    else:
        shape['BillingMode'] = 'PAY_PER_REQUEST'
    ddb.create_table(**shape)
    ctx.on_cleanup(lambda n=name: _gone(ddb, n))
    ddb.get_waiter('table_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    return name


def _puts(keys: list[str]) -> list[dict]:
    return [{'PutRequest': {'Item': {'pk': {'S': k}, 'body': {'S': _PAYLOAD}}}} for k in keys]


def _present(ddb, table: str, key: str) -> bool:
    got = ddb.get_item(TableName=table, Key={'pk': {'S': key}}, ConsistentRead=True,
                       ProjectionExpression='pk')
    return 'Item' in got


@tags('axis:rejection', 'cap:c2', 'concern:data-plane', 'concern:negative-classes',
      'dp:api', 'plane:data')
def run(ctx) -> None:
    """Once a 1-WCU table has no write capacity for any item of a batch, BatchWriteItem raises
    ProvisionedThroughputExceededException naming the table, and none of that batch is written.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/APIReference/API_BatchWriteItem.html
    """
    # The SDK retries this exception by default; one attempt shows the refusal itself.
    writer = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1}))
    ddb = ctx.client('dynamodb', config=Config(retries={'max_attempts': 10, 'mode': 'standard'}))

    twin = _make_table(ctx, ddb, 'ondemand', provisioned=False)
    subject = _make_table(ctx, ddb, 'onewcu', provisioned=True)
    subject_arn = ddb.describe_table(TableName=subject)['Table']['TableArn']

    # Before any heavy batch, a one-unit put is accepted whole by the 1-WCU table and lands.
    first = writer.batch_write_item(RequestItems={subject: [
        {'PutRequest': {'Item': {'pk': {'S': 'small'}}}}]})
    assert first.get('UnprocessedItems') == {}, (
        f'a one-unit put to the 1-WCU table was left unprocessed: '
        f'{len(first.get("UnprocessedItems", {}).get(subject, []))!r} item(s)'
    )
    assert _present(ddb, subject, 'small'), 'the accepted one-unit put is not readable'

    refused = None
    accepted_calls = 0
    for call in range(_MAX_CALLS):
        keys = [f'batch{call}#item{i}' for i in range(_PER_CALL)]
        try:
            out = writer.batch_write_item(RequestItems={subject: _puts(keys)})
        except ClientError as exc:
            refused = (keys, exc.response)
            break
        accepted_calls += 1
        left = out.get('UnprocessedItems', {}).get(subject, [])
        assert len(left) < _PER_CALL, (
            f'call {call!r} answered 200 with all {_PER_CALL!r} puts unprocessed; a batch with '
            f'no item processed for want of throughput must raise instead: {len(left)!r} left'
        )
    assert refused is not None, (
        f'{_MAX_CALLS!r} batches of {_PER_CALL!r} ~350 KB puts were all at least partly '
        f'accepted by a table provisioned at 1 WCU; the write capacity was never enforced'
    )
    keys, response = refused
    error = response['Error']
    assert (error['Code'], error['Message']) == ('ProvisionedThroughputExceededException',
                                                 _REFUSAL), (
        f'after {accepted_calls!r} accepted batches the refusal was {error!r}'
    )
    reasons = response.get('ThrottlingReasons')
    assert reasons == [{'reason': 'TableWriteProvisionedThroughputExceeded',
                        'resource': subject_arn}], (
        f'ThrottlingReasons was {reasons!r}; expected one table-write reason naming the table'
    )

    written = [k for k in keys if _present(ddb, subject, k)]
    assert written == [], f'items of the refused batch were written anyway: {written!r}'

    # The identical batch on an on-demand table is accepted whole and lands.
    out = writer.batch_write_item(RequestItems={twin: _puts(keys)})
    assert out.get('UnprocessedItems') == {}, (
        f'the on-demand table left items unprocessed: '
        f'{len(out.get("UnprocessedItems", {}).get(twin, []))!r}'
    )
    landed = [k for k in keys if _present(ddb, twin, k)]
    assert landed == keys, f'the on-demand table holds {landed!r} of {keys!r}'


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
