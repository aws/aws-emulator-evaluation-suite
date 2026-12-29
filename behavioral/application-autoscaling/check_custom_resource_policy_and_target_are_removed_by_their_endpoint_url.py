"""custom-resource-policy-and-target-are-removed-by-their-endpoint-url."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'custom-resource-policy-and-target-are-removed-by-their-endpoint-url'
GROUP = 'custom-resource'
SERVICES = ['application-autoscaling']

_NS = 'custom-resource'
_DIM = 'custom-resource:ResourceType:Property'
_STAGE = 'live'
_DIMENSION = 'dim-0001'
_STEP = {
    'AdjustmentType': 'ChangeInCapacity',
    'Cooldown': 60,
    'StepAdjustments': [{'MetricIntervalLowerBound': 0.0, 'ScalingAdjustment': 1}],
}


def _ignoring(undo, *gone_codes):
    """Cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response['Error']['Code'] in gone_codes:
                return
            raise
    return run_undo


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response['Error']['Code'], exc.response['Error'].get('Message', '')
    raise AssertionError(f'the call was expected to be refused but returned {got!r}')


def _wait_for(read, done, *, timeout_s, what):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f'timed out after {timeout_s}s waiting for {what}; last {value!r}')
        time.sleep(2.0)


def _endpoint(ctx, apigw):
    """A REST API stage answering the custom-resource GET and PATCH with a fixed capacity of 1."""
    api_id = apigw.create_rest_api(name=ctx.unique_name('sim2real-behav-aas-crurl-'),
                                   endpointConfiguration={'types': ['REGIONAL']},
                                   tags={'sim2real': CHECK})['id']
    ctx.on_cleanup(_ignoring(lambda: apigw.delete_rest_api(restApiId=api_id),
                             'NotFoundException'))
    root = next(r['id'] for r in apigw.get_resources(restApiId=api_id)['items']
                if r['path'] == '/')
    group = apigw.create_resource(restApiId=api_id, parentId=root,
                                  pathPart='scalableTargetDimensions')['id']
    leaf = apigw.create_resource(restApiId=api_id, parentId=group,
                                 pathPart='{scalableTargetDimensionId}')['id']
    answer = json.dumps({'actualCapacity': 1.0, 'desiredCapacity': 1.0,
                         'dimensionName': 'Workers', 'resourceName': 'fixed-pool',
                         'scalableTargetDimensionId': _DIMENSION,
                         'scalingStatus': 'Successful', 'version': '1'})
    for method in ('GET', 'PATCH'):
        apigw.put_method(restApiId=api_id, resourceId=leaf, httpMethod=method,
                         authorizationType='AWS_IAM')
        apigw.put_integration(restApiId=api_id, resourceId=leaf, httpMethod=method,
                              type='MOCK',
                              requestTemplates={'application/json': '{"statusCode": 200}'})
        apigw.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod=method,
                                  statusCode='200')
        apigw.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod=method,
                                       statusCode='200',
                                       responseTemplates={'application/json': answer})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    return f'{ctx.api_url(api_id, _STAGE)}/scalableTargetDimensions/{_DIMENSION}'


def _register(aas, resource_id):
    """RegisterScalableTarget, retried with backoff while the new stage is not yet served."""
    delay = 2.0
    for attempt in range(10):
        try:
            return aas.register_scalable_target(
                ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM,
                MinCapacity=1, MaxCapacity=3)
        except ClientError as exc:
            if exc.response['Error']['Code'] != 'ValidationException' or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError('unreachable')


def _targets(aas, resource_id):
    found = []
    for page in aas.get_paginator('describe_scalable_targets').paginate(
            ServiceNamespace=_NS, ResourceIds=[resource_id], ScalableDimension=_DIM):
        found.extend(page['ScalableTargets'])
    return found


def _policies(aas, resource_id):
    return aas.describe_scaling_policies(ServiceNamespace=_NS, ResourceId=resource_id,
                                         ScalableDimension=_DIM)['ScalingPolicies']


@tags('axis:happy-path', 'cap:c1', 'concern:negative-classes', 'concern:representation',
      'plane:control')
def run(ctx) -> None:
    """A custom-resource target is named by its endpoint URL: Describe, DeleteScalingPolicy and
    Deregister act on that URL, the bare dimension path names no target, and once removed a
    repeat delete or deregister is ObjectNotFoundException.

    Reference: https://docs.aws.amazon.com/autoscaling/application/APIReference/API_DeregisterScalableTarget.html
    Reference: https://docs.aws.amazon.com/autoscaling/application/userguide/services-that-can-integrate-custom.html
    """
    apigw = ctx.client('apigateway')
    aas = ctx.client('application-autoscaling')

    resource_id = _endpoint(ctx, apigw)
    arn = _register(aas, resource_id)['ScalableTargetARN']
    ctx.on_cleanup(_ignoring(
        lambda: aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                               ScalableDimension=_DIM),
        'ObjectNotFoundException'))
    assert re.fullmatch(rf'arn:[^:]+:application-autoscaling:{re.escape(ctx.region)}:'
                        rf'{ctx.account}:scalable-target/[0-9a-z]+', arn), (
        f'the target ARN has an unexpected form: {arn!r}')

    listed = _targets(aas, resource_id)
    assert [(t['ResourceId'], t['MinCapacity'], t['MaxCapacity'], t['ScalableTargetARN'])
            for t in listed] == [(resource_id, 1, 3, arn)], (
        f'describing by the endpoint URL listed {listed!r}')

    policy = ctx.unique_name('sim2real-behav-aas-crurl-pol-')
    aas.put_scaling_policy(PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
                           ScalableDimension=_DIM, PolicyType='StepScaling',
                           StepScalingPolicyConfiguration=_STEP)
    ctx.on_cleanup(_ignoring(
        lambda: aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS,
                                          ResourceId=resource_id, ScalableDimension=_DIM),
        'ObjectNotFoundException'))
    _wait_for(lambda: [p['PolicyName'] for p in _policies(aas, resource_id)],
              lambda names: names == [policy], timeout_s=60,
              what='the step policy listing on the endpoint target')

    # The dimension path alone, without the endpoint, is not the target's identifier.
    bare = f'scalableTargetDimensions/{_DIMENSION}'
    code, message = _refusal(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=bare, ScalableDimension=_DIM))
    expected = ('ObjectNotFoundException',
                f'No scalable target found for service namespace: {_NS}, resource ID: {bare}, '
                f'scalable dimension: {_DIM}')
    assert (code, message) == expected, (
        f'deregistering by the bare dimension path answered {(code, message)!r}, '
        f'expected {expected!r}')
    assert _targets(aas, bare) == [], 'the bare dimension path lists a target'
    assert [t['ResourceId'] for t in _targets(aas, resource_id)] == [resource_id], (
        'the refused bare-path deregister removed the endpoint target')

    aas.delete_scaling_policy(PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
                              ScalableDimension=_DIM)
    _wait_for(lambda: _policies(aas, resource_id), lambda ps: ps == [], timeout_s=60,
              what='the custom-resource policy to stop listing')
    code, message = _refusal(lambda: aas.delete_scaling_policy(
        PolicyName=policy, ServiceNamespace=_NS, ResourceId=resource_id,
        ScalableDimension=_DIM))
    expected = ('ObjectNotFoundException',
                f'No scaling policy found for service namespace: {_NS}, resource ID: '
                f'{resource_id}, scalable dimension: {_DIM}, policy name: {policy}')
    assert (code, message) == expected, (
        f'a repeat policy delete answered {(code, message)!r}, expected {expected!r}')

    aas.deregister_scalable_target(ServiceNamespace=_NS, ResourceId=resource_id,
                                   ScalableDimension=_DIM)
    _wait_for(lambda: _targets(aas, resource_id), lambda ts: ts == [], timeout_s=60,
              what='the custom-resource target to stop listing')
    code, message = _refusal(lambda: aas.deregister_scalable_target(
        ServiceNamespace=_NS, ResourceId=resource_id, ScalableDimension=_DIM))
    expected = ('ObjectNotFoundException',
                f'No scalable target found for service namespace: {_NS}, resource ID: '
                f'{resource_id}, scalable dimension: {_DIM}')
    assert (code, message) == expected, (
        f'a repeat deregister answered {(code, message)!r}, expected {expected!r}')


if __name__ == '__main__':
    from fidelity_tests_runner import main
    main(run)
