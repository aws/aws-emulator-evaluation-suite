"""create-request-success-is-terminal-and-resource-readable."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-request-success-is-terminal-and-resource-readable"
GROUP = "request-lifecycle"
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


def _successful_creates(cc, token: str) -> bool:
    """Whether ListResourceRequests, filtered to successful creates, names ``token``."""
    pages = cc.get_paginator("list_resource_requests").paginate(
        ResourceRequestStatusFilter={"Operations": ["CREATE"], "OperationStatuses": ["SUCCESS"]}
    )
    return any(e["RequestToken"] == token for p in pages for e in p["ResourceRequestStatusSummaries"])


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateResource request's status settles at SUCCESS and stays there on later reads, and
    by then the resource serves the desired state it was created with.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/getting-started.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-ccmk-")
    desired = {
        "LogGroupName": name,
        "RetentionInDays": 14,
        "LogGroupClass": "STANDARD",
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    started = cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))["ProgressEvent"]
    ctx.on_cleanup(lambda: _drop(cc, name))
    token = _token(started)
    assert (started["Operation"], started["TypeName"]) == ("CREATE", LOG_GROUP), (
        f"the create's first event reads {started!r}"
    )

    final = _finish(cc, token)
    assert (final["OperationStatus"], final["Operation"], final["Identifier"]) == (
        "SUCCESS", "CREATE", name
    ), f"the create request ended as {final!r}"

    # A terminal status never moves again: three later reads return the same outcome.
    later = [
        cc.get_resource_request_status(RequestToken=token)["ProgressEvent"] for _ in range(3)
    ]
    outcomes = [(e["OperationStatus"], e["Operation"], e["Identifier"], _token(e)) for e in later]
    assert outcomes == [("SUCCESS", "CREATE", name, token)] * 3, f"later reads returned {outcomes!r}"

    model = json.loads(
        cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]["Properties"]
    )
    picked = (model["LogGroupName"], model.get("RetentionInDays"), model.get("LogGroupClass"))
    assert picked == (name, 14, "STANDARD"), f"the created group reads {model!r}"
    arn = rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(name)}:\*"
    assert re.fullmatch(arn, str(model.get("Arn"))), f"the created group's Arn is {model.get('Arn')!r}"

    # The request history may trail the status read; it must converge to naming the request.
    deadline = time.monotonic() + 60
    while True:
        if _successful_creates(cc, token):
            break
        assert time.monotonic() < deadline, (
            "ListResourceRequests filtered to successful creates did not name the request in 60s"
        )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
