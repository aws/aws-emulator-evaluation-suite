"""stackset-operation-results-two-filters-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stackset-operation-results-two-filters-rejected"
GROUP = "validation"
SERVICES = ["cloudformation"]

_TEMPLATE = json.dumps({"Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED")


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a success: {answer!r}")


def _delete_stack_set(cfn, name: str) -> None:
    try:
        cfn.delete_stack_set(StackSetName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "StackSetNotFoundException":
            raise


def _await_operation(ctx, cfn, name: str, op_id: str) -> str:
    """Poll the stack set operation until it reaches a terminal status, within the budget."""
    budget = min(180.0, (ctx.time_left() or 180.0) - 30.0)
    deadline = time.monotonic() + budget
    while True:
        status = cfn.describe_stack_set_operation(StackSetName=name, OperationId=op_id)[
            "StackSetOperation"
        ]["Status"]
        if status in _TERMINAL or time.monotonic() >= deadline:
            return status
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListStackSetOperationResults takes at most one filter: one OPERATION_RESULT_STATUS filter
    on a finished operation is accepted, and two filters are refused by member-count validation.
    """
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-behav-ssfilt-")
    cfn.create_stack_set(
        StackSetName=name,
        TemplateBody=_TEMPLATE,
        PermissionModel="SELF_MANAGED",
        ClientRequestToken=str(uuid.uuid4()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack_set(cfn, name))

    op_id = str(uuid.uuid4())
    started = cfn.detect_stack_set_drift(StackSetName=name, OperationId=op_id)
    assert started["OperationId"] == op_id, f"drift detection answered {started['OperationId']!r}"
    status = _await_operation(ctx, cfn, name, op_id)
    assert status == "SUCCEEDED", f"drift detection of an instance-less stack set ended {status!r}"

    one = [{"Name": "OPERATION_RESULT_STATUS", "Values": "SUCCEEDED"}]
    listed = cfn.list_stack_set_operation_results(StackSetName=name, OperationId=op_id, Filters=one)
    assert listed["Summaries"] == [], f"one filter listed {listed['Summaries']!r}, expected none"

    two = one + [{"Name": "OPERATION_RESULT_STATUS", "Values": "FAILED"}]
    code, message = _refusal(
        lambda: cfn.list_stack_set_operation_results(StackSetName=name, OperationId=op_id, Filters=two)
    )
    # AWS echoes each filter as an object identity whose hash differs per call; it is masked.
    masked = re.sub(r"@[0-9a-f]+(?=[,\]])", "@<id>", message)
    element = "com.amazonaws.maestro.service.v20160713.OperationResultFilter@<id>"
    assert (code, masked) == (
        "ValidationError",
        f"1 validation error detected: Value '[{element}, {element}]' at 'filters' "
        "failed to satisfy constraint: Member must have length less than or equal to 1",
    ), f"two filters were refused with {(code, message)!r}"

    unfiltered = cfn.list_stack_set_operation_results(StackSetName=name, OperationId=op_id)
    assert unfiltered["Summaries"] == [], (
        f"an instance-less stack set's operation lists results {unfiltered['Summaries']!r}"
    )
    history = cfn.list_stack_set_operations(StackSetName=name)["Summaries"]
    assert [(o["OperationId"], o["Action"], o["Status"]) for o in history] == [
        (op_id, "DETECT_DRIFT", "SUCCEEDED")
    ], f"the stack set's operation history is {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
