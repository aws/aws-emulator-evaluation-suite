"""cfn-sqs-esm-update-scaling-config-above-maximum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, WaiterError

from behavioral_harness import tags

CHECK = "cfn-sqs-esm-update-scaling-config-above-maximum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "sqs"]

_HANDLER_SRC = (
    "def handler(event, context):\n"
    "    return {'records': len(event.get('Records', []))}\n"
)
_INITIAL_MAX_CONCURRENCY = 5
_ABOVE_MAXIMUM = 1001
_REVISED_MAX_CONCURRENCY = 500


def _template(queue_name: str, role_name: str, function_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Queue": {
                "Type": "AWS::SQS::Queue",
                "Properties": {"QueueName": queue_name},
            },
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": role_name,
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole",
                    ],
                },
            },
            "Consumer": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.12",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                    "Timeout": 20,
                    "Code": {"ZipFile": _HANDLER_SRC},
                },
            },
            "Mapping": {
                "Type": "AWS::Lambda::EventSourceMapping",
                "Properties": {
                    "EventSourceArn": {"Fn::GetAtt": ["Queue", "Arn"]},
                    "FunctionName": {"Ref": "Consumer"},
                    "Enabled": True,
                    "ScalingConfig": {"MaximumConcurrency": _INITIAL_MAX_CONCURRENCY},
                },
            },
        },
        "Outputs": {"MappingId": {"Value": {"Ref": "Mapping"}}},
    })


def _wait_for_state(lam, uuid: str, want_state: str, *, max_concurrency: int | None = None,
                    timeout_s: float = 150.0, interval_s: float = 3.0) -> dict:
    """Poll GetEventSourceMapping until ``State`` is ``want_state`` and, when given, its
    ScalingConfig.MaximumConcurrency is ``max_concurrency``; returns that reply."""
    deadline = time.monotonic() + timeout_s
    mapping: dict = {}
    while time.monotonic() < deadline:
        mapping = lam.get_event_source_mapping(UUID=uuid)
        concurrency = mapping.get("ScalingConfig", {}).get("MaximumConcurrency")
        if mapping.get("State") == want_state and (
            max_concurrency is None or concurrency == max_concurrency
        ):
            return mapping
        time.sleep(interval_s)
    raise AssertionError(
        f"mapping {uuid!r} never reached State={want_state!r} with MaximumConcurrency="
        f"{max_concurrency!r} within {timeout_s}s; last State was {mapping.get('State')!r}, "
        f"last ScalingConfig {mapping.get('ScalingConfig')!r}"
    )


def _destroy_stack(cfn, stack_name: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    try:
        cfn.get_waiter("stack_delete_complete").wait(
            StackName=stack_name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
    except WaiterError as exc:
        raise AssertionError(f"stack {stack_name!r} did not reach DELETE_COMPLETE: {exc}") from exc


def _update_error(lam, **kwargs) -> tuple[str, str]:
    """Calls UpdateEventSourceMapping and returns its error code and message.

    Raises if the call unexpectedly succeeds, so a falsy sentinel never reads as a code.
    """
    try:
        lam.update_event_source_mapping(**kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"update_event_source_mapping({kwargs!r}) unexpectedly succeeded")


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEventSourceMapping refuses a ScalingConfig.MaximumConcurrency one past the model's
    documented maximum, and a later, legal update on the same mapping still takes effect.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/with-sqs.html#events-sqs-max-concurrency
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_name = ctx.unique_name("sim2real-cfnesmmax-stk-")
    queue_name = ctx.unique_name("sim2real-cfnesmmax-q-")
    role_name = ctx.unique_name("sim2real-cfnesmmax-role-")
    function_name = ctx.unique_name("sim2real-cfnesmmax-fn-")

    cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(queue_name, role_name, function_name),
        Capabilities=["CAPABILITY_NAMED_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _destroy_stack(cfn, stack_name))
    try:
        cfn.get_waiter("stack_create_complete").wait(
            StackName=stack_name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
        )
    except WaiterError as exc:
        stack = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
        raise AssertionError(
            f"stack {stack_name!r} did not reach CREATE_COMPLETE: "
            f"status={stack['StackStatus']!r} reason={stack.get('StackStatusReason')!r}"
        ) from exc

    outputs = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["Outputs"]
    }
    mapping_uuid = outputs["MappingId"]
    _wait_for_state(lam, mapping_uuid, "Enabled")

    code, message = _update_error(
        lam, UUID=mapping_uuid, ScalingConfig={"MaximumConcurrency": _ABOVE_MAXIMUM}
    )
    expected_message = (
        f"1 validation error detected: Value '{_ABOVE_MAXIMUM}' at "
        f"'scalingConfig.maximumConcurrency' failed to satisfy constraint: "
        f"Member must have value less than or equal to 1000"
    )
    assert (code, message) == ("ValidationException", expected_message), (
        f"expected ('ValidationException', {expected_message!r}) for "
        f"MaximumConcurrency={_ABOVE_MAXIMUM!r}, got {(code, message)!r}"
    )

    unaffected = lam.get_event_source_mapping(UUID=mapping_uuid)
    assert unaffected["ScalingConfig"]["MaximumConcurrency"] == _INITIAL_MAX_CONCURRENCY, (
        f"the refused update must leave ScalingConfig unchanged at "
        f"{_INITIAL_MAX_CONCURRENCY!r}, got {unaffected.get('ScalingConfig')!r}"
    )

    lam.update_event_source_mapping(
        UUID=mapping_uuid, ScalingConfig={"MaximumConcurrency": _REVISED_MAX_CONCURRENCY}
    )
    settled = _wait_for_state(
        lam, mapping_uuid, "Enabled", max_concurrency=_REVISED_MAX_CONCURRENCY
    )
    assert settled["ScalingConfig"]["MaximumConcurrency"] == _REVISED_MAX_CONCURRENCY, (
        f"a legal update on the same mapping must still take effect, expected "
        f"{_REVISED_MAX_CONCURRENCY!r}, got {settled.get('ScalingConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
