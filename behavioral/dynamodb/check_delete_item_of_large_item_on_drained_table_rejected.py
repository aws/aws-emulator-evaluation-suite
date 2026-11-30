"""delete-item-of-large-item-on-drained-table-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-item-of-large-item-on-drained-table-rejected"
GROUP = 'throughput'
SERVICES = ['dynamodb']

THROTTLED = 'ProvisionedThroughputExceededException'
THROTTLED_MESSAGE = ('The level of configured provisioned throughput for the table was exceeded. '
                     'Consider increasing your provisioning level with the UpdateTable API.')
# Each payload item is about 370 KB, so one write or delete of it costs about 370 WCU.
_PAYLOAD = 'p' * 370_000
# Upper bound on the drain: the burst stops at the first refused write.
_MAX_DRAIN_WRITES = 10


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise
    return run_undo


def _drop_table(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter('table_not_exists').wait(TableName=name,
                                            WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _refusal(fn):
    """The ClientError response ``fn`` raises; an unexpected success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f'expected the call to be refused, but it succeeded: {result!r}')


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a 1-WCU table whose write capacity a burst has used up, DeleteItem of a large item is
    refused with ProvisionedThroughputExceededException, its exact message and a table-write
    throttling reason, and the item stays readable; a delete before the burst succeeded.
    """
    setup = ctx.client('dynamodb')
    # No SDK retries: a retried throttle would hide the refusal under test.
    ddb = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1}))
    table = ctx.unique_name('sim2real-ddb-drained-del-')
    setup.create_table(
        TableName=table,
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        BillingMode='PROVISIONED',
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(setup, table), 'ResourceNotFoundException'))
    setup.get_waiter('table_exists').wait(TableName=table,
                                          WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    table_arn = setup.describe_table(TableName=table)['Table']['TableArn']

    # Positive control: before the burst, a delete of a small item is admitted and takes effect.
    setup.put_item(TableName=table, Item={'pk': {'S': 'control'}, 'n': {'N': '1'}})
    old = ddb.delete_item(TableName=table, Key={'pk': {'S': 'control'}},
                          ReturnValues='ALL_OLD')['Attributes']
    assert old == {'pk': {'S': 'control'}, 'n': {'N': '1'}}, (
        f'the admitted delete returned the old image {old!r}')
    gone = setup.get_item(TableName=table, Key={'pk': {'S': 'control'}}, ConsistentRead=True)
    assert 'Item' not in gone, f'the admitted delete left the item behind: {gone.get("Item")!r}'

    stored = []
    drain_codes = []
    for i in range(_MAX_DRAIN_WRITES):
        key = f'large-{i:02d}'
        try:
            ddb.put_item(TableName=table, Item={'pk': {'S': key}, 'payload': {'S': _PAYLOAD}})
        except ClientError as exc:
            drain_codes.append(exc.response['Error']['Code'])
            break
        stored.append(key)
    assert drain_codes == [THROTTLED], (
        f'writes of about 370 WCU each to a 1-WCU table: expected the burst to end on one '
        f'{THROTTLED}, got refusals {drain_codes!r} after {len(stored)!r} admitted writes')
    assert stored, 'the first large write was refused, so there is no large item to delete'

    victim = stored[0]
    resp = _refusal(lambda: ddb.delete_item(TableName=table, Key={'pk': {'S': victim}}))
    err = resp['Error']
    assert err['Code'] == THROTTLED, f'expected {THROTTLED}, got {err["Code"]!r}: {err!r}'
    assert err.get('Message') == THROTTLED_MESSAGE, (
        f'expected the message {THROTTLED_MESSAGE!r}, got {err.get("Message")!r}')
    reasons = [(r.get('reason'), r.get('resource')) for r in resp.get('ThrottlingReasons', [])]
    assert reasons == [('TableWriteProvisionedThroughputExceeded', table_arn)], (
        f'the refused delete must name one table-write throttle on this table, got '
        f'{len(reasons)!r} reasons {[r for r, _ in reasons]!r}, '
        f'resource is this table: {[res == table_arn for _, res in reasons]!r}')

    # Reads draw on read capacity, which the write burst did not touch.
    still = setup.get_item(TableName=table, Key={'pk': {'S': victim}}, ConsistentRead=True,
                           ProjectionExpression='pk')
    assert still.get('Item') == {'pk': {'S': victim}}, (
        f'the refused delete must leave the item in place; a consistent read returned '
        f'{still.get("Item")!r}')


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
