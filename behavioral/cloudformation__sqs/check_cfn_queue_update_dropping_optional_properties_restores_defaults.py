"""cfn-queue-update-dropping-optional-properties-restores-defaults."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-queue-update-dropping-optional-properties-restores-defaults"
GROUP = "stack-update"
SERVICES = ['cloudformation', 'sqs']

@tags("axis:happy-path", "cap:c1", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """An in-place stack update that stops declaring VisibilityTimeout, DelaySeconds and
    RedrivePolicy on an AWS::SQS::Queue completes and returns the queue to the SQS defaults (30, 0,
    no redrive policy) without replacing it."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    declared = {
        "VisibilityTimeout": 45, "DelaySeconds": 3,
        "RedrivePolicy": {"deadLetterTargetArn": {"Fn::GetAtt": ["Dlq", "Arn"]}, "maxReceiveCount": 4},
    }
    template = {
        "Resources": {"Dlq": {"Type": "AWS::SQS::Queue"},
                      "Queue": {"Type": "AWS::SQS::Queue", "Properties": declared}},
        "Outputs": {"QueueUrl": {"Value": {"Ref": "Queue"}}},
    }
    stack = _create_stack(ctx, cfn, template)
    status = _stack_status(ctx, cfn, stack)
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failure_reasons(cfn, stack)!r}"
    url = _outputs(cfn, stack)["QueueUrl"]
    before = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    assert (before["VisibilityTimeout"], before["DelaySeconds"]) == ("45", "3"), (
        f"the declared values did not land: {before!r}")
    assert "RedrivePolicy" in before, f"the declared RedrivePolicy did not land: {before!r}"

    template["Resources"]["Queue"]["Properties"] = {}
    _update_stack(cfn, stack, template)
    status = _stack_status(ctx, cfn, stack)
    assert status == "UPDATE_COMPLETE", (
        f"an update that only stops declaring optional queue properties ended {status}; "
        f"failures: {_failure_reasons(cfn, stack)!r}")
    assert _outputs(cfn, stack)["QueueUrl"] == url, "dropping optional properties replaced the queue"
    after = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
    got = (after.get("VisibilityTimeout"), after.get("DelaySeconds"), after.get("RedrivePolicy"))
    assert got == ("30", "0", None), (
        f"after the update the queue reads VisibilityTimeout/DelaySeconds/RedrivePolicy={got!r}; "
        f"undeclared properties return to the SQS defaults ('30', '0', no redrive policy)")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _poll(ctx, probe, predicate, *, timeout_s, interval_s, description):
    """Poll probe() until predicate(result) holds; raise TimeoutError at the capped deadline."""
    timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{description} not met within {timeout_s:.0f}s; last saw {last!r}")
        time.sleep(interval_s)


_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
             "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
             "DELETE_COMPLETE", "DELETE_FAILED"}


def _stack_status(ctx, cfn, stack: str, *, timeout_s: float = 240.0) -> str:
    return _poll(ctx, lambda: cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"],
                 lambda s: s in _TERMINAL, timeout_s=timeout_s, interval_s=3,
                 description=f"stack {stack} terminal")


def _create_stack(ctx, cfn, template: dict) -> str:
    stack = ctx.unique_name("sim2real-behav-stk-")
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "sim2real-check", "Value": CHECK}])
    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, stack))
    return stack


def _update_stack(cfn, stack: str, template: dict) -> None:
    cfn.update_stack(StackName=stack, TemplateBody=json.dumps(template))


def _outputs(cfn, stack: str) -> dict:
    st = cfn.describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in st.get("Outputs", [])}


def _failure_reasons(cfn, stack: str) -> list[tuple[str, str, str]]:
    events = cfn.describe_stack_events(StackName=stack)["StackEvents"]
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason") or "")
            for e in events if e["ResourceStatus"].endswith("FAILED")]


def _delete_stack(ctx, cfn, stack: str) -> None:
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise

    def gone():
        try:
            return cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return "DELETE_COMPLETE"
            raise

    status = _poll(ctx, gone, lambda s: s in ("DELETE_COMPLETE", "DELETE_FAILED"),
                   timeout_s=240, interval_s=3, description=f"stack {stack} deleted")
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack} ended {status} on delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
