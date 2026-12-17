"""cloudcontrol-unactivated-public-third-party-type-rejected-as-not-found."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-unactivated-public-third-party-type-rejected-as-not-found"
GROUP = "cloudcontrol"
SERVICES = ["cloudcontrol", "cloudformation"]

# Public extensions AWS Quick Start publishes in the registry; none is active in a new account.
_PREFIX = "AWSQS::"


def _refusal(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that is answered raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _public_inactive(cfn) -> dict:
    """The first public third-party resource type under the prefix that this account has not activated."""
    listed = []
    # The public listing reads an extension the account has not activated as NON_PROVISIONABLE,
    # and its filtered pages can be empty while a NextToken remains.
    kwargs = {"Visibility": "PUBLIC", "Type": "RESOURCE", "MaxResults": 100,
              "ProvisioningType": "NON_PROVISIONABLE",
              "Filters": {"Category": "THIRD_PARTY", "TypeNamePrefix": _PREFIX}}
    for _ in range(60):
        page = cfn.list_types(**kwargs)
        listed.extend(page["TypeSummaries"])
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    inactive = sorted((t for t in listed if t.get("IsActivated") is False),
                      key=lambda t: t["TypeName"])
    assert inactive, f"the registry lists no inactive public {_PREFIX} resource type: {listed!r}"
    return inactive[0]


def _finished(cc, token: str, budget_s: float = 150.0) -> dict:
    """The ProgressEvent of a Cloud Control request once it is no longer PENDING or IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _delete_queue(cc, queue: str) -> None:
    """Delete the queue named ``queue`` through Cloud Control, if it exists, and wait for success."""
    urls = [d["Identifier"] for page in cc.get_paginator("list_resources").paginate(
        TypeName="AWS::SQS::Queue") for d in page["ResourceDescriptions"]]
    found = [u for u in urls if u.endswith(f"/{queue}")]
    if not found:
        return
    try:
        token = cc.delete_resource(TypeName="AWS::SQS::Queue", Identifier=found[0])[
            "ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    event = _finished(cc, token)
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"queue delete ended {event!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A public third-party type the registry lists but the account never activated is
    TypeNotFoundException to Cloud Control's reads and writes, while an always-active AWS type serves.
    """
    cfn = ctx.client("cloudformation")
    cc = ctx.client("cloudcontrol")

    summary = _public_inactive(cfn)
    name = summary["TypeName"]
    public = cfn.describe_type(Type="RESOURCE", TypeName=name, PublisherId=summary["PublisherId"])
    assert (public["Visibility"], public.get("IsActivated")) == ("PUBLIC", False), (
        f"the registry describes the public {name!r} as {public['Visibility']!r}, "
        f"activated {public.get('IsActivated')!r}")
    missing = ("TypeNotFoundException", f"The type '{name}' cannot be found.")
    got = _refusal(lambda: cfn.describe_type(Type="RESOURCE", TypeName=name))
    assert got == missing, f"the account's registry view of {name!r}: expected {missing!r}, got {got!r}"

    # Positive control: an AWS type, always activated, is created and read through Cloud Control.
    queue = ctx.unique_name("sim2real-xsvc-ccact-")
    ctx.on_cleanup(lambda: _delete_queue(cc, queue))
    started = cc.create_resource(
        TypeName="AWS::SQS::Queue",
        DesiredState=json.dumps({"QueueName": queue, "Tags": [{"Key": "sim2real", "Value": queue}]}),
    )["ProgressEvent"]
    event = _finished(cc, started["RequestToken"])
    assert event["OperationStatus"] == "SUCCESS", f"the control queue's create ended {event!r}"
    props = json.loads(cc.get_resource(TypeName="AWS::SQS::Queue", Identifier=event["Identifier"])[
        "ResourceDescription"]["Properties"])
    assert props.get("QueueName") == queue, f"Cloud Control reads the control queue as {props!r}"

    for label, call in (
        ("ListResources", lambda: cc.list_resources(TypeName=name)),
        ("GetResource", lambda: cc.get_resource(TypeName=name, Identifier=queue)),
        ("CreateResource", lambda: cc.create_resource(TypeName=name, DesiredState="{}")),
        ("UpdateResource", lambda: cc.update_resource(TypeName=name, Identifier=queue,
                                                      PatchDocument="[]")),
        ("DeleteResource", lambda: cc.delete_resource(TypeName=name, Identifier=queue)),
    ):
        got = _refusal(call)
        assert got == missing, f"{label} on the inactive {name!r}: expected {missing!r}, got {got!r}"

    # The refusals left the account's view of the type as it was: still listed, still inactive.
    again = cfn.describe_type(Type="RESOURCE", TypeName=name, PublisherId=summary["PublisherId"])
    assert again.get("IsActivated") is False, (
        f"the public {name!r} reads activated {again.get('IsActivated')!r} after the refusals")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
