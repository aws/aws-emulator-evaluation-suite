"""cfn-drift-detects-queue-tag-and-redrive-policy-changes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-drift-detects-queue-tag-and-redrive-policy-changes"
GROUP = "drift"
SERVICES = ['cloudformation', 'sqs']

@tags("axis:happy-path", "cap:c1", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Drift detection on an AWS::SQS::Queue reports an out-of-band change to a declared tag
    and the out-of-band removal of a declared RedrivePolicy as MODIFIED property differences."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    template = {"Resources": {
        "Dlq": {"Type": "AWS::SQS::Queue"},
        "Queue": {"Type": "AWS::SQS::Queue", "Properties": {
            "RedrivePolicy": {"deadLetterTargetArn": {"Fn::GetAtt": ["Dlq", "Arn"]}, "maxReceiveCount": 3},
            "Tags": [{"Key": "team", "Value": "blue"}]}}},
        "Outputs": {"Url": {"Value": {"Ref": "Queue"}}}}
    stack = _create_stack(ctx, cfn, template)
    status = _stack_status(ctx, cfn, stack)
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failure_reasons(cfn, stack)!r}"
    url = _outputs(cfn, stack)["Url"]

    def drift() -> dict:
        det = cfn.detect_stack_resource_drift(StackName=stack, LogicalResourceId="Queue")
        d = det["StackResourceDrift"]
        return {"status": d["StackResourceDriftStatus"],
                "paths": sorted(p["PropertyPath"] for p in d.get("PropertyDifferences", []))}

    baseline = drift()
    assert baseline["status"] == "IN_SYNC", f"a freshly created queue reads drift {baseline!r}"

    sqs.tag_queue(QueueUrl=url, Tags={"team": "red"})
    tagged = drift()
    assert tagged["status"] == "MODIFIED" and any(p.startswith("/Tags") for p in tagged["paths"]), (
        f"after the declared tag team=blue was changed to red out of band, drift reads {tagged!r}")

    sqs.tag_queue(QueueUrl=url, Tags={"team": "blue"})
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"RedrivePolicy": ""})
    unlinked = drift()
    assert unlinked["status"] == "MODIFIED" and any(
        p.startswith("/RedrivePolicy") for p in unlinked["paths"]), (
        f"after the declared RedrivePolicy was removed out of band, drift reads {unlinked!r}")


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
