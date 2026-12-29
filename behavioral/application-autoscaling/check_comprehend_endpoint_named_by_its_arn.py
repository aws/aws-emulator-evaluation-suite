"""comprehend-endpoint-named-by-its-arn."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'comprehend-endpoint-named-by-its-arn'
GROUP = 'resource-ids'
SERVICES = ['application-autoscaling']

_NS = 'comprehend'
_DIM = 'comprehend:document-classifier-endpoint:DesiredInferenceUnits'


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response['Error']
        return err.get('Code', ''), err.get('Message', '')
    raise AssertionError(f'expected a refusal, but the call succeeded: {result!r}')


def _deregister_quietly(aas, resource_id: str):
    """Undo an unexpected registration; only the target's not-found code means it is gone."""

    def undo() -> None:
        try:
            aas.deregister_scalable_target(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ObjectNotFoundException':
                raise

    return undo


@tags('axis:rejection', 'cap:c1', 'concern:negative-classes', 'concern:representation',
      'plane:control')
def run(ctx) -> None:
    """A Comprehend classifier endpoint is named by its ARN: registering a type-prefixed id is
    refused as unsupported, the ARN resolves to a missing endpoint, and DeleteScalingPolicy and
    DeregisterScalableTarget answer not-found naming the ARN; neither refusal registers a target.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeleteScalingPolicy.html
    """
    aas = ctx.client('application-autoscaling')
    caller = ctx.client('sts').get_caller_identity()['Arn']
    assert re.fullmatch(rf'arn:[a-z-]+:(iam|sts)::{ctx.account}:.+', caller), (
        f'the caller identity is not an ARN of this account: shape {caller[:12]!r}...')
    partition = caller.split(':')[1]
    name = ctx.unique_name('sim2real-aas-cmp-')
    arn_id = f'arn:{partition}:comprehend:{ctx.region}:{ctx.account}:document-classifier-endpoint/{name}'
    typed_id = f'document-classifier-endpoint/{name}'
    policy = ctx.unique_name('sim2real-aas-cmp-pol-')

    for rid in (typed_id, arn_id):
        ctx.on_cleanup(_deregister_quietly(aas, rid))

    got = _refusal(lambda: aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=typed_id, ScalableDimension=_DIM,
        MinCapacity=1, MaxCapacity=2))
    assert got == ('ValidationException',
                   'Unsupported service namespace, resource type or scalable dimension'), (
        f'registering the type-prefixed endpoint id was answered {got!r}')

    got = _refusal(lambda: aas.register_scalable_target(
        ServiceNamespace=_NS, ResourceId=arn_id, ScalableDimension=_DIM,
        MinCapacity=1, MaxCapacity=2))
    assert got == ('ValidationException',
                   f'Validation failed for resource: {arn_id}, scalable dimension: {_DIM}. '
                   'Reason: RESOURCE_NOT_FOUND: Could not find specified resource.'), (
        f'registering the endpoint ARN of a missing endpoint was answered {got!r}')

    for rid in (arn_id, typed_id):
        listed = aas.describe_scalable_targets(
            ServiceNamespace=_NS, ResourceIds=[rid])['ScalableTargets']
        assert listed == [], f'a refused registration left {len(listed)} scalable target(s)'

    got = _refusal(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=arn_id, ScalableDimension=_DIM))
    assert got == ('ObjectNotFoundException',
                   f'No scaling policy found for service namespace: {_NS}, resource ID: {arn_id}, '
                   f'scalable dimension: {_DIM}, policy name: {policy}'), (
        f'deleting a policy on the endpoint ARN was answered {got!r}')

    got = _refusal(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=arn_id, ScalableDimension=_DIM))
    assert got == ('ObjectNotFoundException',
                   f'No scalable target found for service namespace: {_NS}, resource ID: {arn_id}, '
                   f'scalable dimension: {_DIM}'), (
        f'deregistering the endpoint ARN was answered {got!r}')


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
