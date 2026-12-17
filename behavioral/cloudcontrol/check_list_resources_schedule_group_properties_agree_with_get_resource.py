"""list-resources-schedule-group-properties-agree-with-get-resource."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-schedule-group-properties-agree-with-get-resource"
GROUP = "discovery"
SERVICES = ["cloudcontrol"]

GROUP_TYPE = "AWS::Scheduler::ScheduleGroup"
_ENDED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _bounded(ctx, ceiling_s: float) -> float:
    left = ctx.time_left()
    return ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))


def _ended(ctx, cc, token: str, ceiling_s: float = 120.0) -> dict:
    """Poll a resource request until it ends; raises with its last status at the deadline."""
    cap = _bounded(ctx, ceiling_s)
    stop = time.monotonic() + cap
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _ENDED:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request stayed {event['OperationStatus']!r} for {cap:.0f}s")
        time.sleep(2)


def _drop_group(ctx, cc, name: str):
    """Cleanup that deletes the group through Cloud Control; a failure other than not-found raises."""

    def undo() -> None:
        try:
            token = cc.delete_resource(TypeName=GROUP_TYPE, Identifier=name)[
                "ProgressEvent"]["RequestToken"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _ended(ctx, cc, token, ceiling_s=50.0)
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"schedule group delete ended as {event!r}")

    return undo


def _listed(cc) -> dict[str, dict]:
    pages = cc.get_paginator("list_resources").paginate(TypeName=GROUP_TYPE)
    return {d["Identifier"]: json.loads(d["Properties"]) for page in pages
            for d in page["ResourceDescriptions"]}


def _until_listed(ctx, cc, name: str, present: bool) -> dict[str, dict]:
    """The listing, read until ``name`` is in it (``present``) or out of it."""
    cap = _bounded(ctx, 90.0)
    stop = time.monotonic() + cap
    while True:
        listing = _listed(cc)
        if (name in listing) == present:
            return listing
        if time.monotonic() > stop:
            raise AssertionError(
                f"after {cap:.0f}s the group was still {'absent from' if present else 'in'} the listing"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each property ListResources reports for a schedule group equals GetResource's value, the
    service-built Arn and State among them, and a deleted group leaves the listing and reads not found.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cclist-")

    started = cc.create_resource(TypeName=GROUP_TYPE, DesiredState=json.dumps({
        "Name": name, "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    ctx.on_cleanup(_drop_group(ctx, cc, name))
    made = _ended(ctx, cc, started["ProgressEvent"]["RequestToken"])
    assert made["OperationStatus"] == "SUCCESS", f"schedule group create did not succeed: {made!r}"

    listed = _until_listed(ctx, cc, name, present=True)[name]
    full = json.loads(cc.get_resource(TypeName=GROUP_TYPE, Identifier=name)[
        "ResourceDescription"]["Properties"])
    missing = sorted({"Name", "Arn", "State"} - set(listed))
    assert not missing, f"ListResources omitted {missing!r} for the group: {listed!r}"
    disagreeing = sorted(k for k in listed if listed[k] != full.get(k))
    assert not disagreeing, (
        f"listed properties differ from GetResource on {disagreeing!r}: "
        f"{ {k: (listed[k], full.get(k)) for k in disagreeing}!r}"
    )
    arn = rf"arn:aws[a-z-]*:scheduler:{re.escape(ctx.region)}:{ctx.account}:schedule-group/{re.escape(name)}"
    assert re.fullmatch(arn, listed["Arn"]), (
        f"the listed Arn {listed['Arn']!r} is not the schedule-group ARN built from the region, "
        "account and Name"
    )
    assert re.fullmatch(arn, full.get("Arn", "")), (
        "GetResource's Arn is not the schedule-group ARN built from the region, account and Name"
    )
    assert listed["State"] == "ACTIVE", f"a created group listed State {listed['State']!r}"
    assert full.get("State") == "ACTIVE", f"a created group read State {full.get('State')!r}"
    assert listed["Name"] == name, f"the listed Name was {listed['Name']!r}"

    gone = cc.delete_resource(TypeName=GROUP_TYPE, Identifier=name)
    deleted = _ended(ctx, cc, gone["ProgressEvent"]["RequestToken"])
    assert deleted["OperationStatus"] == "SUCCESS", f"the delete did not succeed: {deleted!r}"
    _until_listed(ctx, cc, name, present=False)
    try:
        after = cc.get_resource(TypeName=GROUP_TYPE, Identifier=name)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        message = exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(f"GetResource still read the deleted group: {after!r}")
    # The message ends with the handler's request token, which no response returns.
    stem, _, token = message.partition("RequestToken: ")
    assert (code, stem) == (
        "ResourceNotFoundException",
        f"{GROUP_TYPE} Handler returned status FAILED: Resource of type '{GROUP_TYPE}' with "
        f"identifier '{name}' was not found. (HandlerErrorCode: NotFound, ",
    ), f"reading the deleted group gave {code!r}: {message!r}"
    assert re.fullmatch(r"[0-9a-f-]{36}\)", token), f"the message ended {token!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
