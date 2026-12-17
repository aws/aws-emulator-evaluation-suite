"""cloudcontrol-delete-of-stack-queue-is-reported-as-deleted-drift."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-delete-of-stack-queue-is-reported-as-deleted-drift"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation", "sqs"]

_NO_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")


def _status_of(cfn, stack_id: str, done: set, budget_s: float = 300.0) -> str:
    stop = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in done:
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    status = _status_of(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _finish(cc, token: str, budget_s: float = 180.0) -> dict:
    """The progress event of a resource request once it leaves PENDING and IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _queue_drift(cfn, stack_id: str, logical: str) -> str:
    row = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId=logical)["StackResourceDrift"]
    return row["StackResourceDriftStatus"]


def _refused_once_gone(call, budget_s: float = 90.0):
    """(code, message) SQS answers call() with once the deleted queue stops serving; deletes settle late."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            answer = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > stop:
            raise AssertionError(f"the queue was expected to be gone, yet it still answers: {answer!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a stack's queue through Cloud Control removes it from SQS, which then refuses a send to
    its URL, and CloudFormation drift detection reports that queue DELETED while its sibling stays
    IN_SYNC; the stack itself still deletes cleanly afterwards.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    sqs = ctx.client("sqs")

    doomed = ctx.unique_name("sim2real-xsvc-dlq-")
    kept = ctx.unique_name("sim2real-xsvc-klq-")
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Doomed": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": doomed}},
            "Kept": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": kept}},
        },
    }
    stack_id = cfn.create_stack(StackName=ctx.unique_name("sim2real-xsvc-dlstk-"),
                                TemplateBody=json.dumps(template),
                                Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(lambda s=stack_id: _remove_stack(cfn, s))
    status = _status_of(cfn, stack_id, {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE"})
    assert status == "CREATE_COMPLETE", f"the stack should create, got {status!r}"
    url = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Doomed")[
        "StackResourceDetail"]["PhysicalResourceId"]
    before = (_queue_drift(cfn, stack_id, "Doomed"), _queue_drift(cfn, stack_id, "Kept"))
    assert before == ("IN_SYNC", "IN_SYNC"), f"both queues should start in sync, got {before!r}"

    event = _finish(cc, cc.delete_resource(TypeName="AWS::SQS::Queue", Identifier=url)["ProgressEvent"]["RequestToken"])
    assert event["OperationStatus"] == "SUCCESS", f"the Cloud Control delete should succeed, got {event!r}"

    gone = _refused_once_gone(lambda: sqs.get_queue_url(QueueName=doomed))
    assert gone == _NO_QUEUE, (
        f"SQS should no longer have the deleted queue, got {gone!r}"
    )
    dead = _refused_once_gone(lambda: sqs.send_message(QueueUrl=url, MessageBody="after delete"))
    assert dead == _NO_QUEUE, f"a send to the deleted queue's URL should be refused, got {dead!r}"
    after = (_queue_drift(cfn, stack_id, "Doomed"), _queue_drift(cfn, stack_id, "Kept"))
    assert after == ("DELETED", "IN_SYNC"), f"drift should mark only the deleted queue, got {after!r}"

    cfn.delete_stack(StackName=stack_id)
    final = _status_of(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    assert final == "DELETE_COMPLETE", f"the stack should still delete, got {final!r}"
    left = _refused_once_gone(lambda: sqs.get_queue_url(QueueName=kept))
    assert left == _NO_QUEUE, f"the stack delete should remove its other queue, got {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
