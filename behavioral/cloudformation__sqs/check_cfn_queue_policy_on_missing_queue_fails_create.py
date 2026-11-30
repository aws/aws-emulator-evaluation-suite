"""cfn-queue-policy-on-missing-queue-fails-create."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-queue-policy-on-missing-queue-fails-create"
GROUP = "stack-create"
SERVICES = ['cloudformation', 'sqs']

@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::SQS::QueuePolicy whose Queues names a queue URL that does not exist fails to
    create and the stack rolls back; the same policy on a queue the stack creates applies."""
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
        "Service": "sns.amazonaws.com"}, "Action": "sqs:SendMessage", "Resource": "*"}]}
    probe = _queue(ctx, sqs, "sim2real-behav-qpol-")
    missing_url = probe["url"].rsplit("/", 1)[0] + "/" + ctx.unique_name("sim2real-absent-")

    bad = _create_stack(ctx, cfn, {"Resources": {"Policy": {"Type": "AWS::SQS::QueuePolicy",
        "Properties": {"Queues": [missing_url], "PolicyDocument": doc}}}})
    status = _stack_status(ctx, cfn, bad)
    assert status == "ROLLBACK_COMPLETE", (
        f"a QueuePolicy on the missing queue {missing_url} ended {status}; it must fail and roll back")
    reasons = [r for r in _failure_reasons(cfn, bad) if r[0] == "Policy"]
    assert reasons and reasons[0][1] == "CREATE_FAILED", f"Policy failure events: {reasons!r}"

    good = _create_stack(ctx, cfn, {"Resources": {
        "Queue": {"Type": "AWS::SQS::Queue"},
        "Policy": {"Type": "AWS::SQS::QueuePolicy",
                   "Properties": {"Queues": [{"Ref": "Queue"}], "PolicyDocument": doc}}},
        "Outputs": {"Url": {"Value": {"Ref": "Queue"}}}})
    status = _stack_status(ctx, cfn, good)
    assert status == "CREATE_COMPLETE", f"control stack ended {status}: {_failure_reasons(cfn, good)!r}"
    policy = sqs.get_queue_attributes(QueueUrl=_outputs(cfn, good)["Url"],
                                      AttributeNames=["Policy"]).get("Attributes", {}).get("Policy")
    assert policy and json.loads(policy)["Statement"][0]["Action"] == "sqs:SendMessage", (
        f"the control queue's policy reads {policy!r}")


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
