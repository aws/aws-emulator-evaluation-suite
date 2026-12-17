"""list-resources-projects-stream-to-name-while-get-reads-full-state."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-projects-stream-to-name-while-get-reads-full-state"
GROUP = "discovery"
SERVICES = ["cloudcontrol"]

STREAM = "AWS::Kinesis::Stream"
_DONE = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _settle(ctx, cc, token: str, ceiling_s: float = 240.0) -> dict:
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


def _drop(ctx, cc, type_name: str, identifier: str):
    """A teardown deleting one resource through Cloud Control; anything but gone raises."""

    def undo() -> None:
        try:
            token = cc.delete_resource(TypeName=type_name, Identifier=identifier)[
                "ProgressEvent"]["RequestToken"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _settle(ctx, cc, token, ceiling_s=50.0)
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"deleting {type_name} failed: {event!r}")

    return undo


def _listed(cc, identifier: str) -> list[dict]:
    """The stream descriptions ListResources returns for ``identifier``, across all pages."""
    found, kwargs = [], {}
    while True:
        page = cc.list_resources(TypeName=STREAM, **kwargs)
        found += [d for d in page["ResourceDescriptions"] if d["Identifier"] == identifier]
        if not page.get("NextToken"):
            return found
        kwargs = {"NextToken": page["NextToken"]}


def _until(ctx, read, done, what: str):
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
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
    """ListResources describes a Kinesis stream by a subset of its properties, its Name alone,
    while GetResource with the listed identifier returns the full state the stream was made with.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cc-proj-")

    created = cc.create_resource(TypeName=STREAM, DesiredState=json.dumps({
        "Name": name,
        "ShardCount": 1,
        "RetentionPeriodHours": 24,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    ctx.on_cleanup(_drop(ctx, cc, STREAM, name))
    done = _settle(ctx, cc, created["ProgressEvent"]["RequestToken"])
    assert (done["OperationStatus"], done.get("Identifier")) == ("SUCCESS", name), (
        f"the stream was not created: {done!r}"
    )

    rows = _until(ctx, lambda: _listed(cc, name), lambda r: len(r) == 1, "the stream listing")
    summary = json.loads(rows[0]["Properties"])
    assert summary == {"Name": name}, f"the listed stream carried {summary!r}, expected Name alone"

    read = cc.get_resource(TypeName=STREAM, Identifier=rows[0]["Identifier"])["ResourceDescription"]
    full = json.loads(read["Properties"])
    assert read["Identifier"] == name, f"GetResource answered for {read['Identifier']!r}"
    configured = {k: full.get(k) for k in ("Name", "ShardCount", "RetentionPeriodHours")}
    assert configured == {"Name": name, "ShardCount": 1, "RetentionPeriodHours": 24}, (
        f"GetResource did not return the state the stream was created with: {configured!r}"
    )
    assert full.get("StreamModeDetails") == {"StreamMode": "PROVISIONED"}, (
        f"the default stream mode reads back as {full.get('StreamModeDetails')!r}"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kinesis:{re.escape(ctx.region)}:{ctx.account}:stream/{re.escape(name)}",
        full.get("Arn", ""),
    ), f"the full state's Arn is not this stream's: {full.get('Arn')!r}"
    assert {"Key": "sim2real", "Value": CHECK} in full.get("Tags", []), (
        f"the stream's tag is missing from the full state: {full.get('Tags')!r}"
    )
    assert set(summary) < set(full), (
        f"the listed keys {sorted(summary)} are not a strict subset of {sorted(full)}"
    )

    gone = cc.delete_resource(TypeName=STREAM, Identifier=name)
    removed = _settle(ctx, cc, gone["ProgressEvent"]["RequestToken"])
    assert removed["OperationStatus"] == "SUCCESS", f"the stream delete did not succeed: {removed!r}"
    after = _until(ctx, lambda: _listed(cc, name), lambda r: r == [], "the stream leaving the listing")
    assert after == [], f"the deleted stream still lists: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
