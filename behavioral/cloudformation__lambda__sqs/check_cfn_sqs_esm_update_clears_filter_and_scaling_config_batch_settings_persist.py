"""cfn-sqs-esm-update-clears-filter-and-scaling-config-batch-settings-persist."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, WaiterError

from behavioral_harness import tags

CHECK = "cfn-sqs-esm-update-clears-filter-and-scaling-config-batch-settings-persist"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda", "sqs"]

_KEEP_PATTERN = json.dumps({"body": {"category": ["sim2real-keep"]}})
_HANDLER_SRC = (
    "def handler(event, context):\n"
    "    return {'records': len(event.get('Records', []))}\n"
)
_BATCH_SIZE = 6
_WINDOW_S = 9
_MAX_CONCURRENCY = 4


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
                    "BatchSize": _BATCH_SIZE,
                    "MaximumBatchingWindowInSeconds": _WINDOW_S,
                    "FilterCriteria": {"Filters": [{"Pattern": _KEEP_PATTERN}]},
                    "ScalingConfig": {"MaximumConcurrency": _MAX_CONCURRENCY},
                },
            },
        },
        "Outputs": {"MappingId": {"Value": {"Ref": "Mapping"}}},
    })


def _wait_for_mapping(lam, uuid: str, satisfied, what: str, *, timeout_s: float = 150.0,
                      interval_s: float = 3.0) -> dict:
    """Poll GetEventSourceMapping until ``satisfied(reply)`` holds; returns that reply."""
    deadline = time.monotonic() + timeout_s
    mapping: dict = {}
    while time.monotonic() < deadline:
        mapping = lam.get_event_source_mapping(UUID=uuid)
        if satisfied(mapping):
            return mapping
        time.sleep(interval_s)
    raise AssertionError(
        f"mapping {uuid!r} never showed {what} within {timeout_s}s; last State was "
        f"{mapping.get('State')!r}, FilterCriteria={mapping.get('FilterCriteria')!r}, "
        f"ScalingConfig={mapping.get('ScalingConfig')!r}"
    )


def _cleared(mapping: dict) -> bool:
    return (
        mapping.get("State") == "Enabled"
        and "FilterCriteria" not in mapping
        and "ScalingConfig" not in mapping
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A settled Enabled mapping shows FilterCriteria and ScalingConfig both absent, with
    BatchSize and MaximumBatchingWindowInSeconds unchanged, after clearing them with empty values.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateEventSourceMapping.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    stack_name = ctx.unique_name("sim2real-cfnesmclr-stk-")
    queue_name = ctx.unique_name("sim2real-cfnesmclr-q-")
    role_name = ctx.unique_name("sim2real-cfnesmclr-role-")
    function_name = ctx.unique_name("sim2real-cfnesmclr-fn-")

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

    baseline = _wait_for_mapping(
        lam, mapping_uuid, lambda m: m.get("State") == "Enabled", "State=Enabled"
    )
    assert baseline["FilterCriteria"]["Filters"] == [{"Pattern": _KEEP_PATTERN}], (
        f"expected the declared filter {[{'Pattern': _KEEP_PATTERN}]!r}, "
        f"got {baseline.get('FilterCriteria')!r}"
    )
    assert baseline["ScalingConfig"]["MaximumConcurrency"] == _MAX_CONCURRENCY, (
        f"expected ScalingConfig.MaximumConcurrency={_MAX_CONCURRENCY!r}, "
        f"got {baseline.get('ScalingConfig')!r}"
    )
    assert baseline["BatchSize"] == _BATCH_SIZE, (
        f"expected BatchSize={_BATCH_SIZE!r}, got {baseline.get('BatchSize')!r}"
    )
    assert baseline["MaximumBatchingWindowInSeconds"] == _WINDOW_S, (
        f"expected MaximumBatchingWindowInSeconds={_WINDOW_S!r}, "
        f"got {baseline.get('MaximumBatchingWindowInSeconds')!r}"
    )

    lam.update_event_source_mapping(UUID=mapping_uuid, FilterCriteria={}, ScalingConfig={})

    # The update applies asynchronously: poll for the cleared representation itself.
    settled = _wait_for_mapping(
        lam, mapping_uuid, _cleared, "State=Enabled with FilterCriteria and ScalingConfig absent"
    )
    assert settled["BatchSize"] == _BATCH_SIZE, (
        f"BatchSize must stay {_BATCH_SIZE!r} when the update names neither key, "
        f"got {settled.get('BatchSize')!r}"
    )
    assert settled["MaximumBatchingWindowInSeconds"] == _WINDOW_S, (
        f"MaximumBatchingWindowInSeconds must stay {_WINDOW_S!r} when the update names neither "
        f"key, got {settled.get('MaximumBatchingWindowInSeconds')!r}"
    )

    # Fetching it again returns the identical, single representation: no residual key reappears.
    reread = lam.get_event_source_mapping(UUID=mapping_uuid)
    assert "FilterCriteria" not in reread and "ScalingConfig" not in reread, (
        f"a second read must show the same cleared representation, got "
        f"FilterCriteria={reread.get('FilterCriteria')!r} ScalingConfig={reread.get('ScalingConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
