"""custom-resource-delete-failure-preserves-dependent-queue-until-retried."""
from __future__ import annotations

import json
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags


def _routed_request(ctx, url, data=None, headers=None, **kwargs):
    """A urllib Request that reaches ``url`` on the target, with ``ctx.endpoint_route``'s headers."""
    target, route = ctx.endpoint_route(url)
    return urllib.request.Request(target, data=data, headers={**(headers or {}), **route}, **kwargs)


CHECK = "custom-resource-delete-failure-preserves-dependent-queue-until-retried"
GROUP = "deploy-custom-resource"
SERVICES = ["cloudformation", "sns", "sqs"]

STACK_TIMEOUT_S = 240.0
REQUEST_TIMEOUT_S = 150.0


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A provider that answers FAILED to a Delete leaves the resource and the stack DELETE_FAILED
    and its dependent queue intact; resubmitting DeleteStack retries just that resource, and a
    SUCCESS answer this time reaches DELETE_COMPLETE and removes the queue.
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn, mailbox_url = _wire_topic_mailbox(ctx, sns, sqs)
    box = _Mailbox(sqs, mailbox_url)
    stacks: list[str] = []
    ctx.on_cleanup(lambda: _teardown(ctx, cfn, box, stacks))

    marker = ctx.unique_name("m-")
    physical_id = ctx.unique_name("sim2real-cr-pid-")
    reason = f"boom-{ctx.unique_name('r-')}"
    template = json.dumps(
        {
            "Resources": {
                "DepQueue": {"Type": "AWS::SQS::Queue", "Properties": {"Tags": [_TAG(CHECK)]}},
                "Thing": {
                    "Type": "Custom::Gate",
                    "DependsOn": "DepQueue",
                    "Properties": {"ServiceToken": topic_arn, "Marker": marker},
                },
            },
            "Outputs": {"QueueUrl": {"Value": {"Ref": "DepQueue"}}},
        }
    )
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-cfn3-depqf-"),
        TemplateBody=template,
        Tags=[_TAG(CHECK)],
    )["StackId"]
    stacks.append(stack_id)

    creq = box.get(lambda r: r["StackId"] == stack_id and r["RequestType"] == "Create", why="Create request")
    assert _respond(ctx, creq, "SUCCESS", physical_id=physical_id) == 200, "PUT of the Create response failed"
    status = _poll_status(cfn, stack_id, why="create")
    assert status == "CREATE_COMPLETE", f"expected CREATE_COMPLETE after a SUCCESS response, got {status!r}"
    queue_url = {
        o["OutputKey"]: o["OutputValue"]
        for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    }["QueueUrl"]
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    # --- First Delete attempt: the provider FAILs it, so Thing and the stack are DELETE_FAILED ---
    cfn.delete_stack(StackName=stack_id)
    dreq1 = box.get(lambda r: r["StackId"] == stack_id and r["RequestType"] == "Delete", why="first Delete request")
    assert _respond(ctx, dreq1, "FAILED", physical_id=physical_id, reason=reason) == 200, (
        "PUT of the FAILED Delete response failed"
    )
    failed_status = _poll_status(cfn, stack_id, why="first delete")
    assert failed_status == "DELETE_FAILED", f"a FAILED Delete response must leave DELETE_FAILED, got {failed_status!r}"
    thing_detail = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Thing")["StackResourceDetail"]
    assert thing_detail["ResourceStatus"] == "DELETE_FAILED", (
        f"Thing must carry DELETE_FAILED after its own provider FAILs the delete; got {thing_detail['ResourceStatus']!r}"
    )
    want_reason = (
        f"Received response status [FAILED] from custom resource. Message returned: {reason} "
        f"(RequestId: {dreq1['RequestId']})"
    )
    assert thing_detail["ResourceStatusReason"] == want_reason, (
        f"Thing's failure reason: expected {want_reason!r}, got {thing_detail.get('ResourceStatusReason')!r}"
    )

    # --- The dependent queue, never reached because Thing's delete never finished, survives -----
    queue_detail = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="DepQueue")["StackResourceDetail"]
    assert queue_detail["ResourceStatus"] == "CREATE_COMPLETE", (
        f"DepQueue must be untouched while Thing's delete is DELETE_FAILED; got {queue_detail['ResourceStatus']!r}"
    )
    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]
    assert attrs["QueueArn"] == queue_arn, (
        f"the queue Thing depends on must still answer GetQueueAttributes after the failed delete; got {attrs!r}"
    )

    # --- Positive control: resubmitting DeleteStack retries Thing, and SUCCESS completes it -----
    cfn.delete_stack(StackName=stack_id)
    dreq2 = box.get(lambda r: r["StackId"] == stack_id and r["RequestType"] == "Delete", why="retried Delete request")
    assert dreq2["RequestId"] != dreq1["RequestId"], "the retried Delete reused the first attempt's RequestId"
    assert dreq2["PhysicalResourceId"] == physical_id, (
        f"the retried Delete request must still carry the provider's physical id; expected {physical_id!r}, "
        f"got {dreq2.get('PhysicalResourceId')!r}"
    )
    assert _respond(ctx, dreq2, "SUCCESS", physical_id=physical_id) == 200, "PUT of the retried Delete response failed"
    final_status = _poll_status(cfn, stack_id, why="retried delete")
    assert final_status == "DELETE_COMPLETE", f"a SUCCESS retry must reach DELETE_COMPLETE, got {final_status!r}"

    gone = _error(lambda: sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"]))
    assert gone == ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist."), (
        f"the queue must be gone once the retried delete completes; GetQueueAttributes raised {gone!r}"
    )


def _TAG(check: str) -> dict:
    return {"Key": "sim2real-check", "Value": check}


def _wire_topic_mailbox(ctx, sns, sqs):
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-cfn3-t-"), Tags=[_TAG(CHECK)]
    )["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))
    mailbox_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-cfn3-mbx-"), tags={"sim2real-check": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(lambda: sqs.delete_queue(QueueUrl=mailbox_url))
    mailbox_arn = sqs.get_queue_attributes(QueueUrl=mailbox_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(
        QueueUrl=mailbox_url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": mailbox_arn,
                            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
                        }
                    ],
                }
            )
        },
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=mailbox_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(lambda: _ignore_missing(lambda: sns.unsubscribe(SubscriptionArn=sub_arn)))
    return topic_arn, mailbox_url


class _Mailbox:
    """Provider-request inbox: requests that do not match the current wait are kept, not dropped."""

    def __init__(self, sqs, queue_url: str):
        self.sqs, self.queue_url, self.backlog = sqs, queue_url, []

    def pull(self) -> None:
        resp = self.sqs.receive_message(QueueUrl=self.queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
        for msg in resp.get("Messages", []):
            self.backlog.append(json.loads(msg["Body"]))
            self.sqs.delete_message(QueueUrl=self.queue_url, ReceiptHandle=msg["ReceiptHandle"])

    def take(self, pred):
        for i, req in enumerate(self.backlog):
            if pred(req):
                return self.backlog.pop(i)
        return None

    def get(self, pred, *, why: str, timeout_s: float = REQUEST_TIMEOUT_S):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            hit = self.take(pred)
            if hit is not None:
                return hit
            self.pull()
        raise AssertionError(
            f"no provider request [{why}] arrived within {timeout_s}s; backlog held "
            f"{[(r.get('RequestType'), r.get('LogicalResourceId')) for r in self.backlog]!r}"
        )


def _respond(ctx, req: dict, status: str, *, physical_id: str, data: dict | None = None, reason: str | None = None) -> int:
    body = {
        "Status": status,
        "PhysicalResourceId": physical_id,
        "StackId": req["StackId"],
        "RequestId": req["RequestId"],
        "LogicalResourceId": req["LogicalResourceId"],
    }
    if data is not None:
        body["Data"] = data
    if reason is not None:
        body["Reason"] = reason
    put = _routed_request(
        ctx, req["ResponseURL"], data=json.dumps(body).encode(), method="PUT", headers={"Content-Type": ""}
    )
    with urllib.request.urlopen(put, timeout=30) as resp:
        return resp.status


def _poll_status(cfn, stack_id: str, *, why: str) -> str:
    deadline = time.monotonic() + STACK_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        last = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not last.endswith("_IN_PROGRESS"):
            return last
        time.sleep(3.0)
    raise AssertionError(f"stack {stack_id!r} still {last!r} after {STACK_TIMEOUT_S}s [{why}]")


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(ctx, cfn, box: _Mailbox, stacks: list[str]) -> None:
    """Delete every stack, answering SUCCESS to any provider request so none waits an hour."""
    deadline = time.monotonic() + 200.0
    remaining = list(stacks)
    errors: list[str] = []
    while remaining and time.monotonic() < deadline:
        for sid in list(remaining):
            status = cfn.describe_stacks(StackName=sid)["Stacks"][0]["StackStatus"]
            if status == "DELETE_COMPLETE":
                remaining.remove(sid)
            elif not status.endswith("_IN_PROGRESS"):
                cfn.delete_stack(StackName=sid)
        box.pull()
        while box.backlog:
            req = box.backlog.pop()
            try:
                _respond(ctx, req, "SUCCESS", physical_id=req.get("PhysicalResourceId") or "sim2real-cleanup")
            except OSError as exc:  # URLError/HTTPError: keep answering the rest, report at the end
                errors.append(f"could not answer {req.get('RequestType')} for {req.get('StackId')}: {exc}")
    if remaining or errors:
        raise RuntimeError(f"stacks not deleted within the teardown budget: {remaining!r}; answer errors: {errors!r}")


def _ignore_missing(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") not in {"NotFound", "InvalidParameter"}:
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
