"""deleting-a-step-policy-strips-only-its-alarm-action-and-keeps-the-alarm."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleting-a-step-policy-strips-only-its-alarm-action-and-keeps-the-alarm'
GROUP = 'scaling-policies'
SERVICES = ['application-autoscaling']

_NS = 'ecs'
_DIM = 'ecs:service:DesiredCount'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response['Error']
        return err.get('Code', ''), err.get('Message', '')
    raise AssertionError(f'expected a refusal, but the call succeeded: {result!r}')


def _until(ctx, probe, done, what: str, budget_s: float = 90.0):
    """Poll ``probe`` until ``done`` holds on its answer; raise naming the last answer."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 120.0))
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f'{what} never held; last read {last!r}')
        time.sleep(2)


def _drop_service(ecs, cluster: str, service: str) -> None:
    try:
        ecs.delete_service(cluster=cluster, service=service, force=True)
    except ClientError as exc:
        if exc.response['Error']['Code'] not in ('ServiceNotFoundException', 'ClusterNotFoundException'):
            raise
        return
    ecs.get_waiter('services_inactive').wait(
        cluster=cluster, services=[service], WaiterConfig={'Delay': 2, 'MaxAttempts': 20})


def _drop_task_definition(ecs, arn: str) -> None:
    ecs.deregister_task_definition(taskDefinition=arn)
    ecs.delete_task_definitions(taskDefinitions=[arn])


def _policy_alarms(aas, resource_id: str) -> dict:
    out, token = {}, None
    while True:
        kwargs = {'ServiceNamespace': _NS, 'ResourceId': resource_id, 'ScalableDimension': _DIM}
        if token:
            kwargs['NextToken'] = token
        page = aas.describe_scaling_policies(**kwargs)
        for p in page['ScalingPolicies']:
            out[p['PolicyName']] = sorted(a['AlarmName'] for a in p.get('Alarms', []))
        token = page.get('NextToken')
        if not token:
            return out


def _alarm_actions(cw, alarm: str):
    found = cw.describe_alarms(AlarmNames=[alarm], AlarmTypes=['MetricAlarm'])['MetricAlarms']
    return [a['AlarmActions'] for a in found]


@tags('axis:happy-path', 'cap:c1', 'concern:negative-classes', 'concern:representation',
      'plane:control')
def run(ctx) -> None:
    """Deleting a step scaling policy removes only its ARN from the customer alarm that invokes
    it and leaves the alarm in place, still invoking the other policy; deleting that one too
    leaves the alarm with no action at all, and a second delete is ObjectNotFoundException.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeleteScalingPolicy.html
    """
    aas = ctx.client('application-autoscaling')
    cw = ctx.client('cloudwatch')
    ecs = ctx.client('ecs')
    ecr = ctx.client('ecr')
    repo = ctx.unique_name('sim2real-aas-step-').lower()
    cluster = ctx.unique_name('sim2real-aas-step-')
    service = ctx.unique_name('sim2real-aas-svc-')
    family = ctx.unique_name('sim2real-aas-td-')
    resource_id = f'service/{cluster}/{service}'
    first = ctx.unique_name('sim2real-aas-out-')
    second = ctx.unique_name('sim2real-aas-out2-')
    alarm = ctx.unique_name('sim2real-aas-alarm-')

    uri = ecr.create_repository(
        repositoryName=repo, tags=[{'Key': 'sim2real', 'Value': CHECK}])['repository']['repositoryUri']
    ctx.on_cleanup(_teardown(lambda r=repo: ecr.delete_repository(repositoryName=r, force=True),
                             'RepositoryNotFoundException'))

    ecs.create_cluster(clusterName=cluster, tags=[{'key': 'sim2real', 'value': CHECK}])
    ctx.on_cleanup(_teardown(lambda c=cluster: ecs.delete_cluster(cluster=c),
                             'ClusterNotFoundException'))

    # The service keeps a desired count of 0, so the image in the check's own repository is
    # never pulled.
    td_arn = ecs.register_task_definition(
        family=family, networkMode='bridge', requiresCompatibilities=['EC2'],
        containerDefinitions=[{'name': 'idle', 'image': f'{uri}:{family}', 'memory': 128,
                               'essential': True}],
        tags=[{'key': 'sim2real', 'value': CHECK}],
    )['taskDefinition']['taskDefinitionArn']
    ctx.on_cleanup(lambda a=td_arn: _drop_task_definition(ecs, a))

    ecs.create_service(cluster=cluster, serviceName=service, taskDefinition=td_arn,
                       desiredCount=0, launchType='EC2',
                       tags=[{'key': 'sim2real', 'value': CHECK}])
    ctx.on_cleanup(lambda c=cluster, s=service: _drop_service(ecs, c, s))

    aas.register_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                 ScalableDimension=_DIM, MinCapacity=0, MaxCapacity=2,
                                 Tags={'sim2real': CHECK})
    ctx.on_cleanup(_teardown(
        lambda r=resource_id: aas.deregister_scalable_target(
            ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM),
        'ObjectNotFoundException'))

    arns = {}
    for name in (first, second):
        arns[name] = aas.put_scaling_policy(
            PolicyName=name, ServiceNamespace=_NS, ResourceId=resource_id,
            ScalableDimension=_DIM, PolicyType='StepScaling',
            StepScalingPolicyConfiguration={
                'AdjustmentType': 'ChangeInCapacity', 'Cooldown': 60,
                'StepAdjustments': [{'MetricIntervalLowerBound': 0.0, 'ScalingAdjustment': 1}],
            },
        )['PolicyARN']
        ctx.on_cleanup(_teardown(
            lambda p=name, r=resource_id: aas.delete_scaling_policy(
                PolicyName=p, ServiceNamespace=_NS, ResourceId=r, ScalableDimension=_DIM),
            'ObjectNotFoundException'))
        assert re.fullmatch(
            rf'arn:[^:]+:autoscaling:{re.escape(ctx.region)}:{ctx.account}:scalingPolicy:'
            rf'[0-9a-f-]+:resource/ecs/{re.escape(resource_id)}:policyName/{re.escape(name)}',
            arns[name]), f'step policy ARN has an unexpected form: {arns[name]!r}'

    # A metric nothing publishes, read as not breaching, keeps the alarm from ever firing.
    cw.put_metric_alarm(
        AlarmName=alarm, Namespace='Sim2Real/StepPolicy', MetricName=alarm,
        Statistic='Sum', Period=60, EvaluationPeriods=1, Threshold=1000.0,
        ComparisonOperator='GreaterThanThreshold', TreatMissingData='notBreaching',
        AlarmActions=[arns[first], arns[second]], Tags=[{'Key': 'sim2real', 'Value': CHECK}],
    )
    ctx.on_cleanup(lambda a=alarm: cw.delete_alarms(AlarmNames=[a]))

    _until(ctx, lambda: _policy_alarms(aas, resource_id),
           lambda got: got == {first: [alarm], second: [alarm]},
           'both step policies listing the alarm that invokes them')

    aas.delete_scaling_policy(PolicyName=first, ServiceNamespace=_NS, ResourceId=resource_id,
                              ScalableDimension=_DIM)

    kept = _until(ctx, lambda: _alarm_actions(cw, alarm),
                  lambda got: len(got) == 1 and arns[first] not in got[0],
                  'the deleted policy leaving the alarm actions')
    assert kept == [[arns[second]]], (
        f'after deleting one policy the alarm carries actions {kept!r}; '
        f'expected only the remaining policy ARN')
    listed = _until(ctx, lambda: _policy_alarms(aas, resource_id),
                    lambda got: first not in got, 'the deleted policy leaving the listing')
    assert listed == {second: [alarm]}, (
        f'after deleting one policy the target lists {listed!r}; expected the other with its alarm')

    got = _refusal(lambda: aas.delete_scaling_policy(
        PolicyName=first, ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM))
    assert got == ('ObjectNotFoundException',
                   f'No scaling policy found for service namespace: {_NS}, resource ID: '
                   f'{resource_id}, scalable dimension: {_DIM}, policy name: {first}'), (
        f'deleting the already deleted policy was answered {got!r}')

    aas.delete_scaling_policy(PolicyName=second, ServiceNamespace=_NS, ResourceId=resource_id,
                              ScalableDimension=_DIM)
    bare = _until(ctx, lambda: _alarm_actions(cw, alarm),
                  lambda got: len(got) == 1 and arns[second] not in got[0],
                  'the second deleted policy leaving the alarm actions')
    assert bare == [[]], f'with both policies deleted the alarm reads actions {bare!r}, expected [[]]'


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
