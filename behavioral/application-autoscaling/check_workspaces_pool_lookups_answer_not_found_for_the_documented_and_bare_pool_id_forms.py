"""workspaces-pool-lookups-answer-not-found-for-the-documented-and-bare-pool-id-forms."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'workspaces-pool-lookups-answer-not-found-for-the-documented-and-bare-pool-id-forms'
GROUP = 'resource-id-forms'
SERVICES = ['application-autoscaling']

_WS_NS = 'workspaces'
_WS_DIM = 'workspaces:workspacespool:DesiredUserSessions'
_DDB_NS = 'dynamodb'
_DDB_DIM = 'dynamodb:table:ReadCapacityUnits'


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(f'expected the call to be refused, but it succeeded: {result!r}')


def _ignore_missing(fn, code: str):
    """Teardown that runs ``fn`` and accepts only the resource's own not-found ``code``."""
    def run() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response['Error']['Code'] != code:
                raise
    return run


def _remove_table(ddb, name: str) -> None:
    """Delete the table, waiting out a brief UPDATING state, then wait until it is gone."""
    for attempt in range(6):
        try:
            ddb.delete_table(TableName=name)
            break
        except ClientError as exc:
            code = exc.response['Error']['Code']
            if code == 'ResourceNotFoundException':
                return
            if code != 'ResourceInUseException' or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 4))
    ddb.get_waiter('table_not_exists').wait(
        TableName=name, WaiterConfig={'Delay': 2, 'MaxAttempts': 18})


def _targets(aas, ns: str, resource_id: str) -> list:
    pages = aas.get_paginator('describe_scalable_targets').paginate(
        ServiceNamespace=ns, ResourceIds=[resource_id])
    return [(t['ResourceId'], t['ScalableDimension'], t['MinCapacity'], t['MaxCapacity'])
            for page in pages for t in page['ScalableTargets']]


def _until(ctx, read, want):
    """Re-read until ``read()`` equals ``want`` or a bounded window ends; return the last read."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 90.0)))
    got = read()
    while got != want and time.monotonic() < deadline:
        time.sleep(2)
        got = read()
    return got


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """Listing finds a registered table target and deregister removes it once; then listing and
    deregister on an unregistered workspacespool/<pool ID> and on the bare pool ID find nothing,
    and deregister answers ObjectNotFoundException naming the form sent.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeregisterScalableTarget.html
    """
    aas = ctx.client('application-autoscaling')
    ddb = ctx.client('dynamodb')

    # Control: a target that exists answers the same two lookups.
    table = ctx.unique_name('sim2real-aas-lookup-')
    ddb.create_table(
        TableName=table,
        AttributeDefinitions=[{'AttributeName': 'id', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'id', 'KeyType': 'HASH'}],
        BillingMode='PROVISIONED',
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_table(ddb, table))
    ddb.get_waiter('table_exists').wait(
        TableName=table, WaiterConfig={'Delay': 2, 'MaxAttempts': 90})
    table_id = f'table/{table}'
    ctx.on_cleanup(_ignore_missing(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_DDB_NS, ResourceId=table_id, ScalableDimension=_DDB_DIM),
        'ObjectNotFoundException'))
    aas.register_scalable_target(
        ServiceNamespace=_DDB_NS, ResourceId=table_id, ScalableDimension=_DDB_DIM,
        MinCapacity=1, MaxCapacity=1)
    want = [(table_id, _DDB_DIM, 1, 1)]
    listed = _until(ctx, lambda: _targets(aas, _DDB_NS, table_id), want)
    assert listed == want, f'the registered table target lists as {listed!r}, expected {want!r}'

    aas.deregister_scalable_target(
        ServiceNamespace=_DDB_NS, ResourceId=table_id, ScalableDimension=_DDB_DIM)
    listed = _until(ctx, lambda: _targets(aas, _DDB_NS, table_id), [])
    assert listed == [], f'the deregistered table target is still listed: {listed!r}'
    found = _refusal(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_DDB_NS, ResourceId=table_id, ScalableDimension=_DDB_DIM))
    assert found == ('ObjectNotFoundException', (
        f'No scalable target found for service namespace: {_DDB_NS}, resource ID: '
        f'{table_id}, scalable dimension: {_DDB_DIM}')), (
        f'deregistering the table target a second time gave {found!r}')

    # A pool ID no account holds: the documented wspool- prefix and nine lowercase hex characters.
    digest = hashlib.sha256(ctx.unique_name('sim2real-wspool-').encode()).hexdigest()
    pool_id = f'wspool-{digest[:9]}'
    for form, resource_id in (('documented', f'workspacespool/{pool_id}'), ('bare', pool_id)):
        listed = _targets(aas, _WS_NS, resource_id)
        assert listed == [], f'the unregistered {form} pool ID form lists {listed!r}'
        found = _refusal(lambda r=resource_id: aas.deregister_scalable_target(
            ServiceNamespace=_WS_NS, ResourceId=r, ScalableDimension=_WS_DIM))
        assert found == ('ObjectNotFoundException', (
            f'No scalable target found for service namespace: {_WS_NS}, resource ID: '
            f'{resource_id}, scalable dimension: {_WS_DIM}')), (
            f'deregistering the {form} pool ID form gave {found!r}')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
