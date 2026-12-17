"""partiql-update-contending-with-transactions-refused-only-as-conflict."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-update-contending-with-transactions-refused-only-as-conflict"
GROUP = 'transactions'
SERVICES = ['dynamodb']

CONFLICT = 'TransactionConflictException'
CONFLICT_MESSAGE = 'Transaction is ongoing for the item'
CANCELLED = 'TransactionCanceledException'
HOT = 'counter#hot'
# Items each transaction writes beside the contended counter.
SIDE_ITEMS = 4
TXN_CALLERS = 5
STATEMENT_CALLERS = 5
# At most this many contention rounds; the loop ends at the first refused statement.
MAX_ROUNDS = 4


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


def _cancel_message(n_items):
    """The cancellation text when only the first of ``n_items`` items conflicted."""
    codes = ', '.join(['TransactionConflict'] + ['None'] * (n_items - 1))
    return ('Transaction cancelled, please refer cancellation reasons for specific reasons '
            f'[{codes}]')


def _stored_keys(ddb, table, keys):
    """The subset of ``keys`` present in ``table``, read strongly consistent."""
    found = set()
    pending = {table: {'Keys': [{'pk': {'S': k}} for k in keys], 'ConsistentRead': True,
                       'ProjectionExpression': 'pk'}}
    for _ in range(8):
        got = ddb.batch_get_item(RequestItems=pending)
        found.update(i['pk']['S'] for i in got['Responses'].get(table, []))
        pending = got.get('UnprocessedKeys') or {}
        if not pending:
            return found
        time.sleep(1)
    raise AssertionError(f'BatchGetItem left keys unprocessed after 8 reads: {pending!r}')


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL UPDATE contending with TransactWriteItems on the same item is refused only with
    TransactionConflictException and its exact message, a losing transaction writes none of its
    items, and the counter equals the committed increments exactly.
    """
    setup = ctx.client('dynamodb')
    # One attempt per call, so each refusal is observed rather than retried away.
    racer = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1},
                                                 max_pool_connections=TXN_CALLERS + STATEMENT_CALLERS))
    table = ctx.unique_name('sim2real-ddb-pql-race-')
    setup.create_table(
        TableName=table,
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(setup, table), 'ResourceNotFoundException'))
    setup.get_waiter('table_exists').wait(TableName=table,
                                          WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    setup.put_item(TableName=table, Item={'pk': {'S': HOT}, 'hits': {'N': '0'}})

    statement = f'UPDATE "{table}" SET hits = hits + ? WHERE pk = ?'
    params = [{'N': '1'}, {'S': HOT}]

    def transaction(tag):
        items = [{'Update': {'TableName': table, 'Key': {'pk': {'S': HOT}},
                             'UpdateExpression': 'ADD hits :one',
                             'ExpressionAttributeValues': {':one': {'N': '1'}}}}]
        items += [{'Put': {'TableName': table, 'Item': {'pk': {'S': f'side#{tag}#{j}'}}}}
                  for j in range(SIDE_ITEMS)]
        return items

    # Positive control: uncontended, the statement and the transaction each add one.
    racer.execute_statement(Statement=statement, Parameters=params)
    racer.transact_write_items(TransactItems=transaction('control'))
    hits = setup.get_item(TableName=table, Key={'pk': {'S': HOT}},
                          ConsistentRead=True)['Item']['hits']['N']
    assert hits == '2', f'one statement and one transaction must leave hits at 2, got {hits!r}'

    def call(job):
        kind, tag = job
        try:
            if kind == 'txn':
                racer.transact_write_items(TransactItems=transaction(tag))
            else:
                racer.execute_statement(Statement=statement, Parameters=params)
        except ClientError as exc:
            err = exc.response.get('Error', {})
            return kind, tag, (err.get('Code'), err.get('Message'))
        return kind, tag, None

    outcomes = []
    for rnd in range(MAX_ROUNDS):
        jobs = []
        for i in range(max(TXN_CALLERS, STATEMENT_CALLERS)):
            if i < TXN_CALLERS:
                jobs.append(('txn', f'r{rnd}c{i}'))
            if i < STATEMENT_CALLERS:
                jobs.append(('stmt', f'r{rnd}s{i}'))
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            outcomes.extend(pool.map(call, jobs))
        if any(kind == 'stmt' and err for kind, _, err in outcomes):
            break

    stmt_errors = [err for kind, _, err in outcomes if kind == 'stmt' and err]
    odd = sorted({e for e in stmt_errors if e != (CONFLICT, CONFLICT_MESSAGE)})
    assert not odd, (f'a contended PartiQL UPDATE is refused only as {(CONFLICT, CONFLICT_MESSAGE)!r}; '
                     f'got {odd!r}')

    expected_cancel = (CANCELLED, _cancel_message(SIDE_ITEMS + 1))
    txn_errors = sorted({err for kind, _, err in outcomes if kind == 'txn' and err})
    assert txn_errors in ([], [expected_cancel]), (
        f'a transaction losing on the counter is cancelled as {expected_cancel!r}; got {txn_errors!r}')

    committed = [tag for kind, tag, err in outcomes if kind == 'txn' and not err]
    lost = [tag for kind, tag, err in outcomes if kind == 'txn' and err]
    side = {f'side#{tag}#{j}' for tag in committed + lost for j in range(SIDE_ITEMS)}
    stored = _stored_keys(setup, table, sorted(side))
    want = {f'side#{tag}#{j}' for tag in committed for j in range(SIDE_ITEMS)}
    assert stored == want, (
        f'committed transactions write every side item and cancelled ones none: missing '
        f'{sorted(want - stored)!r}, unexpected {sorted(stored - want)!r}')

    accepted = sum(1 for _, _, err in outcomes if not err)
    hits = setup.get_item(TableName=table, Key={'pk': {'S': HOT}},
                          ConsistentRead=True)['Item']['hits']['N']
    assert hits == str(2 + accepted), (
        f'the counter must equal the control plus every accepted call ({2 + accepted!r}), got '
        f'{hits!r} with {len(stmt_errors)!r} refused statements and {len(lost)!r} cancelled '
        f'transactions')


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
