"""list-resources-identifies-topic-by-server-built-arn-not-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-identifies-topic-by-server-built-arn-not-name"
GROUP = "discovery"
SERVICES = ["cloudcontrol"]

TOPIC = "AWS::SNS::Topic"
_DONE = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _settle(ctx, cc, token: str, ceiling_s: float = 120.0) -> dict:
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


def _listed(cc, needle: str) -> list[dict]:
    """Every listed topic description whose identifier ends with ``needle``, across all pages."""
    found, kwargs = [], {}
    while True:
        page = cc.list_resources(TypeName=TOPIC, **kwargs)
        found += [d for d in page["ResourceDescriptions"] if d["Identifier"].endswith(needle)]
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
    """ListResources names a topic by its primary identifier, the TopicArn AWS builds from the
    region, account and name, not by the TopicName sent; that identifier reads and deletes it,
    after which the listing no longer holds it.
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cc-arnid-")

    created = cc.create_resource(TypeName=TOPIC, DesiredState=json.dumps({
        "TopicName": name,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    done = _settle(ctx, cc, created["ProgressEvent"]["RequestToken"])
    assert done["OperationStatus"] == "SUCCESS", f"the topic was not created: {done!r}"
    identifier = done["Identifier"]
    ctx.on_cleanup(_drop(ctx, cc, TOPIC, identifier))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", identifier
    ), f"the create's identifier is not this topic's ARN: {identifier!r}"

    rows = _until(ctx, lambda: _listed(cc, f":{name}"), lambda r: len(r) == 1, "the topic listing")
    row = rows[0]
    assert row["Identifier"] == identifier, (
        f"ListResources identified the topic as {row['Identifier']!r}, not by the ARN"
    )
    assert json.loads(row["Properties"]).get("TopicArn") == identifier, (
        f"the listed properties do not carry the identifier as TopicArn: {row['Properties']!r}"
    )
    assert _listed(cc, name) == rows and row["Identifier"] != name, (
        "a listing entry identified only by the bare TopicName appeared"
    )

    read = cc.get_resource(TypeName=TOPIC, Identifier=row["Identifier"])["ResourceDescription"]
    props = json.loads(read["Properties"])
    assert (read["Identifier"], props.get("TopicName")) == (identifier, name), (
        f"GetResource with the listed identifier answered {read['Identifier']!r} / "
        f"{props.get('TopicName')!r}"
    )

    gone = cc.delete_resource(TypeName=TOPIC, Identifier=row["Identifier"])
    removed = _settle(ctx, cc, gone["ProgressEvent"]["RequestToken"])
    assert (removed["OperationStatus"], removed["Identifier"]) == ("SUCCESS", identifier), (
        f"deleting by the listed identifier did not succeed: {removed!r}"
    )
    left = _until(ctx, lambda: _listed(cc, f":{name}"), lambda r: r == [], "the topic leaving the listing")
    assert left == [], f"the deleted topic still lists: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
