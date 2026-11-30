"""durable-config-execution-timeout-ceiling-lifecycle."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-config-execution-timeout-ceiling-lifecycle"
GROUP = "durable-config"
SERVICES = ["cloudformation", "iam", "lambda"]

_EXECUTION_TIMEOUT_CEILING = 31622400  # Lambda DurableConfig.ExecutionTimeout max, in seconds
_CODE = {"ZipFile": "def handler(event, context):\n    return {'ok': True}\n"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_stack(cfn, stack_id: str, timeout_s: float = 300.0) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; DELETE_FAILED or a timeout raises."""
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        described = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = described["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(
                f"stack {stack_id!r} DELETE_FAILED: {described.get('StackStatusReason')!r}"
            )
        time.sleep(5)
    raise AssertionError(f"stack {stack_id!r} not DELETE_COMPLETE within {timeout_s}s; last {status!r}")


def _function_template(role_arn, durable_config):
    properties = {
        "Runtime": "python3.13",
        "Handler": "index.handler",
        "Role": role_arn,
        "Code": _CODE,
    }
    if durable_config is not None:
        properties["DurableConfig"] = durable_config
    return {"Resources": {"DurableFunction": {"Type": "AWS::Lambda::Function", "Properties": properties}}}


def _stack_terminal_state(cfn, stack_name, deadline_s):
    deadline = time.monotonic() + deadline_s
    status, reason = None, None
    while time.monotonic() < deadline:
        described = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
        status = described["StackStatus"]
        reason = described.get("StackStatusReason")
        if not status.endswith("IN_PROGRESS"):
            return status, reason
        time.sleep(5)
    raise AssertionError(
        f"stack {stack_name!r} did not reach a terminal state within {deadline_s}s; last status {status!r}"
    )


def _physical_function_name(cfn, stack_name):
    resource = cfn.describe_stack_resources(StackName=stack_name, LogicalResourceId="DurableFunction")
    return resource["StackResources"][0]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DurableConfig.ExecutionTimeout one past 31622400 is refused at the property; the ceiling
    itself creates the function, a later update to ExecutionTimeout/RetentionPeriodInDays changes
    it in place, and dropping DurableConfig replaces the function, deleting the old one.
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    role_name = ctx.unique_name("sim2real-behav-durable-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust_policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_arn = role["Role"]["Arn"]

    # One past the ceiling is refused by the template's own property validation, before
    # CloudFormation ever calls CreateFunction.
    over_ceiling = _EXECUTION_TIMEOUT_CEILING + 1
    reject_stack = ctx.unique_name("sim2real-behav-durable-over-")
    reject_template = _function_template(role_arn, {"ExecutionTimeout": over_ceiling, "RetentionPeriodInDays": 1})
    reject_id = cfn.create_stack(
        StackName=reject_stack, TemplateBody=json.dumps(reject_template), OnFailure="DO_NOTHING"
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, reject_id))

    reject_status, _ = _stack_terminal_state(cfn, reject_stack, 180)
    assert reject_status == "CREATE_FAILED", (
        f"expected CREATE_FAILED for ExecutionTimeout {over_ceiling}, got {reject_status!r}"
    )

    events = cfn.describe_events(StackName=reject_stack)["OperationEvents"]
    validation_events = [
        e
        for e in events
        if e.get("EventType") == "VALIDATION_ERROR" and e.get("LogicalResourceId") == "DurableFunction"
    ]
    assert len(validation_events) == 1, f"expected exactly one validation error event, got {validation_events!r}"
    validation = validation_events[0]
    expected_validation = (
        "PROPERTY_VALIDATION",
        f"#/DurableConfig/ExecutionTimeout: {over_ceiling} is not less or equal to {_EXECUTION_TIMEOUT_CEILING}",
    )
    actual_validation = (validation.get("ValidationName"), validation.get("ValidationStatusReason"))
    assert actual_validation == expected_validation, f"expected {expected_validation!r}, got {actual_validation!r}"
    assert validation.get("ValidationPath") == (
        "/Resources/DurableFunction/Properties/DurableConfig/ExecutionTimeout"
    ), f"unexpected validation path {validation.get('ValidationPath')!r}"

    # The ceiling itself is accepted: the positive control for the refusal above.
    initial_retention = 1
    good_template = _function_template(
        role_arn, {"ExecutionTimeout": _EXECUTION_TIMEOUT_CEILING, "RetentionPeriodInDays": initial_retention}
    )
    propagation_deadline = time.monotonic() + 180
    lifecycle_stack = None
    attempt = 0
    while lifecycle_stack is None:
        attempt += 1
        candidate = ctx.unique_name(f"sim2real-behav-durable-life{attempt}-")
        candidate_id = cfn.create_stack(
            StackName=candidate, TemplateBody=json.dumps(good_template), OnFailure="DO_NOTHING"
        )["StackId"]
        ctx.on_cleanup(lambda sid=candidate_id: _delete_stack(cfn, sid))
        create_status, create_reason = _stack_terminal_state(cfn, candidate, 180)
        if create_status == "CREATE_COMPLETE":
            lifecycle_stack = candidate
            break
        # The role was just created; Lambda may not yet see it as assumable (IAM propagation).
        if time.monotonic() > propagation_deadline or "assum" not in (create_reason or "").lower():
            raise AssertionError(
                f"expected CREATE_COMPLETE for ExecutionTimeout {_EXECUTION_TIMEOUT_CEILING}, "
                f"got {create_status!r}: {create_reason!r}"
            )
        time.sleep(5)

    fn_1 = _physical_function_name(cfn, lifecycle_stack)
    config_1 = lam.get_function_configuration(FunctionName=fn_1)["DurableConfig"]
    assert config_1 == {
        "ExecutionTimeout": _EXECUTION_TIMEOUT_CEILING,
        "RetentionPeriodInDays": initial_retention,
    }, f"unexpected DurableConfig after create: {config_1!r}"

    # Changing ExecutionTimeout/RetentionPeriodInDays on an existing durable function updates it
    # in place: the physical resource (function) is unchanged.
    updated_timeout = 7200
    updated_retention = 5
    update_template = _function_template(
        role_arn, {"ExecutionTimeout": updated_timeout, "RetentionPeriodInDays": updated_retention}
    )
    cfn.update_stack(StackName=lifecycle_stack, TemplateBody=json.dumps(update_template))
    update_status, update_reason = _stack_terminal_state(cfn, lifecycle_stack, 180)
    assert update_status == "UPDATE_COMPLETE", f"expected UPDATE_COMPLETE, got {update_status!r}: {update_reason!r}"

    fn_2 = _physical_function_name(cfn, lifecycle_stack)
    assert fn_2 == fn_1, f"changing DurableConfig values replaced the function: {fn_1!r} -> {fn_2!r}"
    config_2 = lam.get_function_configuration(FunctionName=fn_2)["DurableConfig"]
    assert config_2 == {
        "ExecutionTimeout": updated_timeout,
        "RetentionPeriodInDays": updated_retention,
    }, f"unexpected DurableConfig after in-place update: {config_2!r}"

    # Dropping DurableConfig entirely replaces the function: a new physical resource appears and
    # the old one is deleted.
    drop_template = _function_template(role_arn, None)
    cfn.update_stack(StackName=lifecycle_stack, TemplateBody=json.dumps(drop_template))
    drop_status, drop_reason = _stack_terminal_state(cfn, lifecycle_stack, 180)
    assert drop_status == "UPDATE_COMPLETE", f"expected UPDATE_COMPLETE, got {drop_status!r}: {drop_reason!r}"

    fn_3 = _physical_function_name(cfn, lifecycle_stack)
    assert fn_3 != fn_2, f"dropping DurableConfig kept the same function {fn_2!r}, expected replacement"
    config_3 = lam.get_function_configuration(FunctionName=fn_3)
    assert "DurableConfig" not in config_3, f"new function still carries DurableConfig: {config_3.get('DurableConfig')!r}"

    expected_gone_message = f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_2}"
    try:
        lam.get_function_configuration(FunctionName=fn_2)
    except ClientError as exc:
        err = exc.response.get("Error", {})
        assert err.get("Code") == "ResourceNotFoundException", f"unexpected error code {err.get('Code')!r}"
        assert err.get("Message") == expected_gone_message, f"unexpected message {err.get('Message')!r}"
    else:
        raise AssertionError(f"replaced function {fn_2!r} is still reachable after the update")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
