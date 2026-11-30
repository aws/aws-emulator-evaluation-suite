"""update-item-ordering-comparison-against-binary-set-operand-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-item-ordering-comparison-against-binary-set-operand-rejected'
GROUP = 'expressions'
SERVICES = ['dynamodb']

ORDERING_OPERATORS = ('<', '<=', '>', '>=')


def _waiter_config(ctx) -> dict:
    """Waiter attempts sized from the time the check has left, never below a small floor."""
    left = ctx.time_left() or 300.0
    return {'Delay': 2, 'MaxAttempts': max(5, int(max(0.0, left - 60.0) // 2))}


def _drop_table(ctx, ddb, name: str) -> None:
    try:
        ddb.delete_table(TableName=name)
    except ClientError as exc:
        if exc.response['Error']['Code'] == 'ResourceNotFoundException':
            return
        raise
    ddb.get_waiter('table_not_exists').wait(TableName=name, WaiterConfig=_waiter_config(ctx))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error']['Message']
    raise AssertionError(f'the update was expected to be refused but was accepted: {out!r}')


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A condition comparing a binary set with <, <=, > or >= is refused as a type error, the item
    is left as it was, and the same update conditioned on = against the set (in any order) applies.
    """
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-bsord-')
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'id', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'id', 'KeyType': 'HASH'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda t=table: _drop_table(ctx, ddb, t))
    ddb.get_waiter('table_exists').wait(TableName=table, WaiterConfig=_waiter_config(ctx))

    key = {'id': {'S': 'blob-holder'}}
    stored = [b'\x0a\x0b', b'\xfe']
    ddb.put_item(TableName=table, Item={**key, 'chunks': {'BS': stored}, 'rev': {'N': '1'}})

    for op in ORDERING_OPERATORS:
        code, message = _refusal(lambda op=op: ddb.update_item(
            TableName=table, Key=key,
            UpdateExpression='SET rev = :next',
            ConditionExpression=f'chunks {op} :probe',
            ExpressionAttributeValues={':next': {'N': '99'}, ':probe': {'BS': stored}},
        ))
        expected = (
            '1 validation error detected: Invalid ConditionExpression: '
            'Incorrect operand type for operator or function; '
            f'operator or function: {op}, operand type: BS'
        )
        assert (code, message) == ('ValidationException', expected), (
            f'comparing a binary set with {op!r} answered {(code, message)!r}, '
            f'expected {("ValidationException", expected)!r}'
        )

    after_refusals = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert after_refusals['rev'] == {'N': '1'}, (
        f'a refused conditional update still changed rev to {after_refusals["rev"]!r}'
    )
    assert sorted(after_refusals['chunks']['BS']) == sorted(stored), (
        f'the binary set changed under refused updates: {after_refusals["chunks"]!r}'
    )

    ddb.update_item(
        TableName=table, Key=key,
        UpdateExpression='SET rev = :next',
        ConditionExpression='chunks = :probe',
        ExpressionAttributeValues={':next': {'N': '2'}, ':probe': {'BS': list(reversed(stored))}},
    )
    applied = ddb.get_item(TableName=table, Key=key, ConsistentRead=True)['Item']
    assert applied['rev'] == {'N': '2'}, (
        f'an equality condition on the same binary set did not let the update apply: '
        f'rev is {applied["rev"]!r}, expected 2'
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
