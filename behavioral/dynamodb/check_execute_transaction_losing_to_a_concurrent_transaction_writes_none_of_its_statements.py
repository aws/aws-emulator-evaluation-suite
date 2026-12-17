"""execute-transaction-losing-to-a-concurrent-transaction-writes-none-of-its-statements."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "execute-transaction-losing-to-a-concurrent-transaction-writes-none-of-its-statements"
GROUP = 'transactions'
SERVICES = ['dynamodb']

ACCOUNT_KEY = 'ledger#main'
# Rows each PartiQL transaction inserts beside its update of the shared ledger row.
ROWS_PER_TX = 3
PARTIQL_CALLERS = 5
CLASSIC_CALLERS = 5
# Upper bound on contention rounds; the loop ends once a PartiQL transaction is cancelled.
MAX_ROUNDS = 4


def _cancelled(n_statements):
    """The refusal when only the first of ``n_statements`` conflicted."""
    reasons = ', '.join(['TransactionConflict'] + ['None'] * (n_statements - 1))
    return ('TransactionCanceledException',
            f'Transaction cancelled, please refer cancellation reasons for specific reasons '
            f'[{reasons}]')


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise
    return run_undo


def _delete_and_wait(ddb, name):
    ddb.delete_table(TableName=name)
    ddb.get_waiter('table_not_exists').wait(TableName=name,
                                            WaiterConfig={'Delay': 2, 'MaxAttempts': 90})


def _rows_held(ddb, table, keys):
    """The members of ``keys`` stored in ``table``, read with ConsistentRead."""
    held = set()
    ask = {table: {'Keys': [{'pk': {'S': k}} for k in keys], 'ConsistentRead': True}}
    for _ in range(8):
        out = ddb.batch_get_item(RequestItems=ask)
        held.update(r['pk']['S'] for r in out['Responses'].get(table, []))
        ask = out.get('UnprocessedKeys') or {}
        if not ask:
            return held
        time.sleep(1)
    raise AssertionError(f'BatchGetItem still had unprocessed keys after 8 reads: {ask!r}')


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PartiQL ExecuteTransaction that loses a shared row to a concurrent TransactWriteItems is
    cancelled with TransactionCanceledException naming TransactionConflict on that statement only,
    and inserts none of its other rows; the ledger counts exactly the committed transactions.
    """
    owner = ctx.client('dynamodb')
    # One attempt each: a cancelled transaction must surface, not be retried.
    ddb = ctx.client('dynamodb', config=Config(retries={'total_max_attempts': 1},
                                               max_pool_connections=PARTIQL_CALLERS + CLASSIC_CALLERS))
    table = ctx.unique_name('sim2real-ddb-etx-race-')
    owner.create_table(
        TableName=table,
        KeySchema=[{'AttributeName': 'pk', 'KeyType': 'HASH'}],
        AttributeDefinitions=[{'AttributeName': 'pk', 'AttributeType': 'S'}],
        BillingMode='PAY_PER_REQUEST',
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _delete_and_wait(owner, table), 'ResourceNotFoundException'))
    owner.get_waiter('table_exists').wait(TableName=table,
                                          WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    owner.put_item(TableName=table, Item={'pk': {'S': ACCOUNT_KEY}, 'posted': {'N': '0'}})

    def partiql_tx(label):
        stmts = [{'Statement': f'UPDATE "{table}" SET posted = posted + ? WHERE pk = ?',
                  'Parameters': [{'N': '1'}, {'S': ACCOUNT_KEY}]}]
        stmts += [{'Statement': f'INSERT INTO "{table}" VALUE {{\'pk\': ?}}',
                   'Parameters': [{'S': f'entry#{label}#{k}'}]} for k in range(ROWS_PER_TX)]
        return stmts

    classic = [{'Update': {'TableName': table, 'Key': {'pk': {'S': ACCOUNT_KEY}},
                           'UpdateExpression': 'ADD posted :one',
                           'ExpressionAttributeValues': {':one': {'N': '1'}}}}]

    # Positive control: alone, the PartiQL transaction commits all of its statements.
    ddb.execute_transaction(TransactStatements=partiql_tx('alone'))
    held = _rows_held(owner, table, [f'entry#alone#{k}' for k in range(ROWS_PER_TX)])
    assert len(held) == ROWS_PER_TX, f'the uncontended transaction inserted {sorted(held)!r}'

    def attempt(job):
        kind, label = job
        try:
            if kind == 'partiql':
                ddb.execute_transaction(TransactStatements=partiql_tx(label))
            else:
                ddb.transact_write_items(TransactItems=classic)
        except ClientError as exc:
            e = exc.response['Error']
            return kind, label, (e.get('Code'), e.get('Message'))
        return kind, label, None

    log = []
    for rnd in range(MAX_ROUNDS):
        jobs = [('partiql', f'p{rnd}-{i}') for i in range(PARTIQL_CALLERS)]
        jobs += [('classic', f'c{rnd}-{i}') for i in range(CLASSIC_CALLERS)]
        with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
            log.extend(pool.map(attempt, jobs))
        if any(kind == 'partiql' and err for kind, _, err in log):
            break

    want_partiql = _cancelled(ROWS_PER_TX + 1)
    partiql_errors = sorted({err for kind, _, err in log if kind == 'partiql' and err})
    assert partiql_errors, (
        f'no PartiQL transaction was cancelled in {MAX_ROUNDS} rounds, so the losing case '
        f'was never observed')
    assert partiql_errors == [want_partiql], (
        f'a losing PartiQL transaction is refused as {want_partiql!r}, got {partiql_errors!r}')
    want_classic = _cancelled(1)
    classic_errors = sorted({err for kind, _, err in log if kind == 'classic' and err})
    assert classic_errors in ([], [want_classic]), (
        f'a losing TransactWriteItems is refused as {want_classic!r}, got {classic_errors!r}')

    won = [label for kind, label, err in log if kind == 'partiql' and not err]
    lost = [label for kind, label, err in log if kind == 'partiql' and err]
    every = [f'entry#{label}#{k}' for label in won + lost for k in range(ROWS_PER_TX)]
    held = _rows_held(owner, table, every)
    expect = {f'entry#{label}#{k}' for label in won for k in range(ROWS_PER_TX)}
    assert held == expect, (
        f'committed transactions insert all their rows, cancelled ones none: missing '
        f'{sorted(expect - held)!r}, unexpected {sorted(held - expect)!r}')

    committed = 1 + sum(1 for _, _, err in log if not err)
    ledger = owner.get_item(TableName=table, Key={'pk': {'S': ACCOUNT_KEY}},
                            ConsistentRead=True)['Item']['posted']['N']
    assert ledger == str(committed), (
        f'the ledger must count every committed transaction ({committed!r}), got {ledger!r} '
        f'with {len(lost)!r} cancelled PartiQL transactions')


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
