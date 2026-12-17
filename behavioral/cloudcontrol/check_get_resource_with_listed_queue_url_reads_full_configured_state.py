"""get-resource-with-listed-queue-url-reads-full-configured-state."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-with-listed-queue-url-reads-full-configured-state"
GROUP = "discovery"
SERVICES = ["cloudcontrol"]

QUEUE = "AWS::SQS::Queue"
_DONE = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _settle(ctx, cc, token: str, ceiling_s: float = 150.0) -> dict:
    """Read a resource request until its OperationStatus is terminal; raise at the deadline."""
    left = ctx.time_left()
    cap = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _DONE:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request never reached a terminal status in {cap:.0f}s: {event!r}")
        time.sleep(2)


def _drop_queue(sqs, url: str):
    """A teardown deleting the queue at ``url``; only a queue already gone passes quietly."""

    def undo() -> None:
        try:
            sqs.delete_queue(QueueUrl=url)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AWS.SimpleQueueService.NonExistentQueue":
                raise

    return undo


def _listed(cc, suffix: str) -> list[dict]:
    """Every listed queue description whose identifier ends with ``suffix``, across all pages."""
    found, kwargs = [], {}
    while True:
        page = cc.list_resources(TypeName=QUEUE, **kwargs)
        found += [d for d in page["ResourceDescriptions"] if d["Identifier"].endswith(suffix)]
        if not page.get("NextToken"):
            return found
        kwargs = {"NextToken": page["NextToken"]}


def _until(ctx, read, done, what: str):
    left = ctx.time_left()
    cap = 90.0 if left is None else max(5.0, min(90.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResources gives a queue only its URL, as identifier and sole property; GetResource with
    that listed identifier returns the queue's full current state, the values set at create included.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html
    """
    cc = ctx.client("cloudcontrol")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-cc-qread-")

    created = cc.create_resource(TypeName=QUEUE, DesiredState=json.dumps({
        "QueueName": name,
        "DelaySeconds": 7,
        "VisibilityTimeout": 45,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    done = _settle(ctx, cc, created["ProgressEvent"]["RequestToken"])
    assert done["OperationStatus"] == "SUCCESS", f"the queue was not created: {done!r}"
    ctx.on_cleanup(_drop_queue(sqs, done["Identifier"]))

    rows = _until(ctx, lambda: _listed(cc, f"/{name}"), lambda r: len(r) == 1, "the queue listing")
    listed_id = rows[0]["Identifier"]
    assert re.fullmatch(rf"https://\S+/{ctx.account}/{re.escape(name)}", listed_id), (
        f"the listed identifier is not this queue's URL: {listed_id!r}"
    )
    assert listed_id == done["Identifier"], "the listed identifier differs from the create's"
    summary = json.loads(rows[0]["Properties"])
    assert summary == {"QueueUrl": listed_id}, (
        f"the listed queue carried {sorted(summary)}, expected QueueUrl alone"
    )

    read = cc.get_resource(TypeName=QUEUE, Identifier=listed_id)["ResourceDescription"]
    full = json.loads(read["Properties"])
    assert read["Identifier"] == listed_id, "GetResource answered for another identifier"
    configured = {k: full.get(k) for k in ("QueueName", "DelaySeconds", "VisibilityTimeout")}
    assert configured == {"QueueName": name, "DelaySeconds": 7, "VisibilityTimeout": 45}, (
        f"GetResource did not return the state the queue was created with: {configured!r}"
    )
    assert full.get("QueueUrl") == listed_id, "the full state's QueueUrl is not the listed identifier"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}",
        full.get("Arn", ""),
    ), f"the full state's Arn is not this queue's: {full.get('Arn')!r}"
    assert full.get("Tags") == [{"Key": "sim2real", "Value": CHECK}], (
        f"the queue's tags read back as {full.get('Tags')!r}"
    )
    assert {"MessageRetentionPeriod", "MaximumMessageSize"} <= set(full), (
        f"GetResource omitted the queue's defaulted attributes: {sorted(full)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
