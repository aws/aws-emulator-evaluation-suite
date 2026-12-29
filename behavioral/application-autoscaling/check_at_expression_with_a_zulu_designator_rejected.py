"""at-expression-with-a-zulu-designator-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'at-expression-with-a-zulu-designator-rejected'
GROUP = 'scheduled-actions'
SERVICES = ['application-autoscaling', 'dynamodb']

_NS = 'dynamodb'
_READ = 'dynamodb:table:ReadCapacityUnits'
_LOCAL = '2035-06-15T04:30:00'


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise
    return run_undo


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response['Error'].get('Code'), exc.response['Error'].get('Message')
    raise AssertionError(f'expected a refusal, but the call succeeded: {result!r}')


def _actions(aas, resource_id, *names):
    """The target's scheduled actions, only those named when ``names`` is given."""
    found, token = [], None
    while True:
        extra = {'ScheduledActionNames': list(names)} if names else {}
        if token:
            extra['NextToken'] = token
        page = aas.describe_scheduled_actions(ServiceNamespace=_NS, ResourceId=resource_id,
                                              ScalableDimension=_READ, **extra)
        found.extend(page['ScheduledActions'])
        token = page.get('NextToken')
        if not token:
            return found


def _drop_action(aas, resource_id, name):
    """Teardown deleting the named scheduled action on the target, if it exists."""
    return _teardown(
        lambda: aas.delete_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                                            ScalableDimension=_READ, ScheduledActionName=name),
        'ObjectNotFoundException')


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'plane:control')
def run(ctx) -> None:
    """PutScheduledAction refuses an at() timestamp ending in a Z designator with
    ValidationException and stores nothing, while the same timestamp without it is stored.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_PutScheduledAction.html
    """
    aas = ctx.client('application-autoscaling')
    ddb = ctx.client('dynamodb')
    table = ctx.unique_name('sim2real-aas-zulu-')
    resource_id = f'table/{table}'
    refused = ctx.unique_name('sim2real-aas-atz-')
    legal = ctx.unique_name('sim2real-aas-at-')

    ddb.create_table(
        TableName=table, AttributeDefinitions=[{'AttributeName': 'k', 'AttributeType': 'S'}],
        KeySchema=[{'AttributeName': 'k', 'KeyType': 'HASH'}], BillingMode='PROVISIONED',
        ProvisionedThroughput={'ReadCapacityUnits': 1, 'WriteCapacityUnits': 1},
        Tags=[{'Key': 'sim2real', 'Value': CHECK}])
    ctx.on_cleanup(_teardown(lambda: ddb.delete_table(TableName=table),
                             'ResourceNotFoundException'))
    ddb.get_waiter('table_exists').wait(TableName=table,
                                        WaiterConfig={'Delay': 2, 'MaxAttempts': 90})

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_READ, MinCapacity=1, MaxCapacity=4)
    ctx.on_cleanup(_teardown(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_READ),
        'ObjectNotFoundException'))
    # Registered before the puts, so an unexpected acceptance is still deleted.
    ctx.on_cleanup(_drop_action(aas, resource_id, refused))
    ctx.on_cleanup(_drop_action(aas, resource_id, legal))

    zulu = f'{_LOCAL}Z'
    got = _refusal(lambda: aas.put_scheduled_action(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_READ,
        ScheduledActionName=refused, Schedule=f'at({zulu})',
        ScalableTargetAction={'MinCapacity': 2}))
    assert got == (
        'ValidationException',
        'Invalid schedule expression. Details: Invalid schedule at DateTime expression: '
        f'Invalid format: "{zulu}" is malformed at "Z"'), (
        f'an at() timestamp ending in Z was answered {got!r}')

    absent = _actions(aas, resource_id, refused)
    assert absent == [], f'the refused put still left {len(absent)} scheduled actions stored'

    aas.put_scheduled_action(ServiceNamespace=_NS, ResourceId=resource_id,
                             ScalableDimension=_READ, ScheduledActionName=legal,
                             Schedule=f'at({_LOCAL})', ScalableTargetAction={'MinCapacity': 2})
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    stored = _actions(aas, resource_id)
    # A fresh put may take a moment to list; wait for the legal action itself.
    while (not any(a['ScheduledActionName'] == legal for a in stored)
           and time.monotonic() < deadline):
        time.sleep(2)
        stored = _actions(aas, resource_id)
    # Once the legal action lists, the target's whole action list holds it alone, so the
    # refused put stored nothing under its name or with its Z schedule.
    under_refused = sum(a['ScheduledActionName'] == refused for a in stored)
    assert [(a['ScheduledActionName'], a['Schedule']) for a in stored] == [
            (legal, f'at({_LOCAL})')], (
        f'the target lists {len(stored)} scheduled actions with schedules '
        f'{[a["Schedule"] for a in stored]!r}, {under_refused} under the refused name; '
        f'expected only the action at({_LOCAL})')
    assert stored[0]['ScalableTargetAction'] == {'MinCapacity': 2}, (
        f'the stored action carries {stored[0]["ScalableTargetAction"]!r}, expected MinCapacity 2')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
