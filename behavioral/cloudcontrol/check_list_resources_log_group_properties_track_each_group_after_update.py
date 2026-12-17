"""list-resources-log-group-properties-track-each-group-after-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-log-group-properties-track-each-group-after-update"
GROUP = "listing"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
DONE = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _token(event: dict) -> str:
    """The event's RequestToken, held to the model's RequestToken length and pattern."""
    token = event["RequestToken"]
    assert isinstance(token, str) and TOKEN.fullmatch(token), f"the RequestToken reads {token!r}"
    return token


def _finish(cc, token: str, budget_s: float = 120.0) -> dict:
    """Read the request's ProgressEvent until it reaches a terminal OperationStatus."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in DONE:
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request stayed {event['OperationStatus']!r} for {budget_s}s")
        time.sleep(2)


def _drop(cc, name: str) -> None:
    """Delete the log group through Cloud Control; an already absent group counts as deleted."""
    try:
        token = _token(cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _finish(cc, token)
    if event["OperationStatus"] == "FAILED" and event.get("ErrorCode") == "NotFound":
        return
    if event["OperationStatus"] != "SUCCESS":
        raise AssertionError(f"deleting log group {name!r} ended as {event!r}")


def _make(ctx, cc, desired: dict) -> None:
    desired = dict(desired, Tags=[{"Key": "sim2real", "Value": CHECK}])
    name = desired["LogGroupName"]
    token = _token(
        cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))["ProgressEvent"]
    )
    ctx.on_cleanup(lambda n=name: _drop(cc, n))
    event = _finish(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"creating {name!r} ended as {event!r}"


def _listed_properties(cc, names: set) -> dict:
    """{identifier: parsed Properties} for each of ``names`` that ListResources returns."""
    found = {}
    for page in cc.get_paginator("list_resources").paginate(TypeName=LOG_GROUP):
        for desc in page["ResourceDescriptions"]:
            if desc["Identifier"] in names:
                found[desc["Identifier"]] = json.loads(desc["Properties"])
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListResources for AWS::Logs::LogGroup carries each group's own current properties: an
    updated retention, a group with none, and the Arn GetResource reports.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/getting-started.html
    """
    cc = ctx.client("cloudcontrol")
    timed = ctx.unique_name("sim2real-cclsa-")
    open_ended = ctx.unique_name("sim2real-cclsb-")
    _make(ctx, cc, {"LogGroupName": timed, "RetentionInDays": 30})
    _make(ctx, cc, {"LogGroupName": open_ended, "LogGroupClass": "INFREQUENT_ACCESS"})

    patch = json.dumps([{"op": "replace", "path": "/RetentionInDays", "value": 60}])
    token = _token(
        cc.update_resource(TypeName=LOG_GROUP, Identifier=timed, PatchDocument=patch)["ProgressEvent"]
    )
    updated = _finish(cc, token)
    assert updated["OperationStatus"] == "SUCCESS", f"the retention update ended as {updated!r}"

    wanted = {timed, open_ended}
    # The listing may trail the update; it must converge to the updated retention.
    deadline = time.monotonic() + 60
    while True:
        listed = _listed_properties(cc, wanted)
        if set(listed) == wanted and listed[timed].get("RetentionInDays") == 60:
            break
        assert time.monotonic() < deadline, f"ListResources still reports {listed!r} after 60s"
        time.sleep(2)

    timed_props, open_props = listed[timed], listed[open_ended]
    assert timed_props["LogGroupName"] == timed, f"{timed!r} lists as {timed_props!r}"
    assert (open_props["LogGroupName"], open_props.get("LogGroupClass")) == (
        open_ended, "INFREQUENT_ACCESS"
    ), f"{open_ended!r} lists as {open_props!r}"
    assert "RetentionInDays" not in open_props, (
        f"{open_ended!r} was created without retention but lists {open_props['RetentionInDays']!r}"
    )
    for name, props in ((timed, timed_props), (open_ended, open_props)):
        read = json.loads(
            cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]["Properties"]
        )
        assert re.fullmatch(
            rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(name)}:\*",
            read["Arn"],
        ), f"GetResource reports Arn {read['Arn']!r} for {name!r}"
        assert props.get("Arn") == read["Arn"], (
            f"{name!r} lists Arn {props.get('Arn')!r} but GetResource reports {read['Arn']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
