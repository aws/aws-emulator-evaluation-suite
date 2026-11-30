"""transact-write-on-drained-one-wcu-table-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transact-write-on-drained-one-wcu-table-rejected"
GROUP = 'throughput'
SERVICES = ['dynamodb']

THROTTLED = 'ProvisionedThroughputExceededException'
THROTTLED_MESSAGE = ('The level of configured provisioned throughput for the table was exceeded. '
                     'Consider increasing your provisioning level with the UpdateTable API.')
# About 360 KB per filler item: each admitted write spends about 360 WCU.
_FILLER = 'f' * 360_000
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


def _order(table, order_id, qty):
    """A two-item transaction: an order row and its line row, written together or not at all."""
    return [
        {'Put': {'TableName': table,
                 'Item': {'pk': {'S': f'order#{order_id}'}, 'qty': {'N': str(qty)}},
                 'ConditionExpression': 'attribute_not_exists(pk)'}},
        {'Put': {'TableName': table,
                 'Item': {'pk': {'S': f'line#{order_id}'}, 'qty': {'N': str(qty)}}}},
    ]


def _present(ddb, table, order_id):
    keys = [f'order#{order_id}', f'line#{order_id}']
    out = []
    for k in keys:
        got = ddb.get_item(TableName=table, Key={'pk': {'S': k}}, ConsistentRead=True)
        if 'Item' in got:
            out.append(k)
    return out


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """On a 1-WCU table whose write capacity a burst has used up, TransactWriteItems is refused
    with ProvisionedThroughputExceededException and its exact message and writes neither of its
    items; the same transaction shape before the burst committed both.
    """
    setup = ctx.client('dynamodb')
    # No SDK retries: a retried throttle would hide the refusal under test.
    ddb = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1}))
    table = ctx.unique_name('sim2real-ddb-drained-tx-')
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

    # Positive control: before the burst the two-item transaction commits both items.
    ddb.transact_write_items(TransactItems=_order(table, 'early', 3))
    assert _present(setup, table, 'early') == ['order#early', 'line#early'], (
        f'the admitted transaction must write both items, found {_present(setup, table, "early")!r}')

    admitted = 0
    drain_codes = []
    for i in range(_MAX_DRAIN_WRITES):
        try:
            ddb.put_item(TableName=table,
                         Item={'pk': {'S': f'filler-{i:02d}'}, 'blob': {'S': _FILLER}})
        except ClientError as exc:
            drain_codes.append(exc.response['Error']['Code'])
            break
        admitted += 1
    assert drain_codes == [THROTTLED], (
        f'writes of about 360 WCU each to a 1-WCU table: expected the burst to end on one '
        f'{THROTTLED}, got refusals {drain_codes!r} after {admitted!r} admitted writes')

    resp = _refusal(lambda: ddb.transact_write_items(TransactItems=_order(table, 'late', 5)))
    err = resp['Error']
    assert err['Code'] == THROTTLED, f'expected {THROTTLED}, got {err["Code"]!r}: {err!r}'
    assert err.get('Message') == THROTTLED_MESSAGE, (
        f'expected the message {THROTTLED_MESSAGE!r}, got {err.get("Message")!r}')

    # Reads draw on read capacity, which the write burst did not touch.
    assert _present(setup, table, 'late') == [], (
        f'a refused transaction must write nothing, found {_present(setup, table, "late")!r}')
    assert _present(setup, table, 'early') == ['order#early', 'line#early'], (
        f'the refusal must not disturb the committed transaction, found '
        f'{_present(setup, table, "early")!r}')


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
