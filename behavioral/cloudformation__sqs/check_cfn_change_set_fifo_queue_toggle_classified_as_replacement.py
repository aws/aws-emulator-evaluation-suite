"""cfn-change-set-fifo-queue-toggle-classified-as-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-change-set-fifo-queue-toggle-classified-as-replacement"
GROUP = "change-set"
SERVICES = ['cloudformation', 'sqs']

@tags("axis:happy-path", "cap:c1", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A change set that flips FifoQueue on an AWS::SQS::Queue classifies the change as a
    replacement (Replacement=True, FifoQueue RequiresRecreation=Always), while a VisibilityTimeout
    change on the same queue is an in-place modify."""
    cfn = ctx.client("cloudformation")
    template = {"Resources": {"Queue": {"Type": "AWS::SQS::Queue",
                                        "Properties": {"FifoQueue": True, "VisibilityTimeout": 30}}}}
    stack = _create_stack(ctx, cfn, template)
    status = _stack_status(ctx, cfn, stack)
    assert status == "CREATE_COMPLETE", f"create ended {status}: {_failure_reasons(cfn, stack)!r}"

    def classify(props: dict) -> dict:
        name = ctx.unique_name("cs-")
        body = {"Resources": {"Queue": {"Type": "AWS::SQS::Queue", "Properties": props}}}
        cfn.create_change_set(StackName=stack, ChangeSetName=name, TemplateBody=json.dumps(body))
        ctx.on_cleanup(_teardown(lambda: cfn.delete_change_set(StackName=stack, ChangeSetName=name),
                                 "ChangeSetNotFound", "ValidationError"))
        cs = _poll(ctx, lambda: cfn.describe_change_set(StackName=stack, ChangeSetName=name),
                   lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s=90,
                   interval_s=2, description=f"change set {name} computed")
        assert cs["Status"] == "CREATE_COMPLETE", f"change set {name} failed: {cs.get('StatusReason')!r}"
        changes = [c["ResourceChange"] for c in cs["Changes"]]
        assert len(changes) == 1 and changes[0]["LogicalResourceId"] == "Queue", f"changes: {changes!r}"
        return changes[0]

    vt = classify({"FifoQueue": True, "VisibilityTimeout": 60})
    assert (vt["Action"], vt.get("Replacement")) == ("Modify", "False"), (
        f"a VisibilityTimeout change classified as {vt['Action']}/{vt.get('Replacement')!r}")

    flip = classify({"VisibilityTimeout": 30})
    recreation = {d["Target"].get("Name"): d["Target"].get("RequiresRecreation")
                  for d in flip.get("Details", [])}
    assert (flip["Action"], flip.get("Replacement")) == ("Modify", "True"), (
        f"dropping FifoQueue (a create-only property) classified as "
        f"{flip['Action']}/{flip.get('Replacement')!r} with details {recreation!r}; expected a replacement")
    assert recreation.get("FifoQueue") == "Always", (
        f"FifoQueue RequiresRecreation is {recreation.get('FifoQueue')!r}, expected 'Always'")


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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _queue(ctx, sqs, prefix: str, attrs: dict | None = None, fifo: bool = False) -> dict:
    """Create a queue (teardown registered) and return its name, url and arn."""
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attributes = dict(attrs or {})
    if fifo:
        attributes["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attributes,
                           tags={"sim2real-check": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    return {"name": name, "url": url, "arn": arn}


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
