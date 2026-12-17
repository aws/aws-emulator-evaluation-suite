"""agent-space-without-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-space-without-name-rejected"
GROUP = "validation"
SERVICES = ["cloudcontrol"]

KIND = "AWS::SecurityAgent::AgentSpace"
FINAL = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    span = cap_s if left is None else max(30.0, min(cap_s, left - 20))
    return time.monotonic() + span


def _finish(cc, ctx, request_token: str, cap_s: float = 240.0) -> dict:
    """Poll a resource request until its OperationStatus is final."""
    until = _deadline(ctx, cap_s)
    while True:
        ev = cc.get_resource_request_status(RequestToken=request_token)["ProgressEvent"]
        if ev.get("OperationStatus") in FINAL:
            return ev
        if time.monotonic() > until:
            raise AssertionError(f"resource request never reached a final status: {ev!r}")
        time.sleep(2)


def _undo_create(cc, ctx, request_token: str) -> None:
    """Delete the agent space a create request produced, waiting for the delete to finish."""
    ev = _finish(cc, ctx, request_token, cap_s=120)
    if not ev.get("Identifier"):
        return
    try:
        out = cc.delete_resource(TypeName=KIND, Identifier=ev["Identifier"])["ProgressEvent"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = _finish(cc, ctx, out["RequestToken"], cap_s=120)
    if end.get("OperationStatus") != "SUCCESS" and end.get("ErrorCode") != "NotFound":
        raise AssertionError(f"deleting the agent space did not succeed: {end!r}")


def _rejection(call) -> tuple[str, str]:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {answer!r}")


def _spaces_described(cc, marker: str) -> list[str]:
    """Identifiers of every listed agent space whose Description is ``marker``."""
    found = []
    for page in cc.get_paginator("list_resources").paginate(TypeName=KIND):
        for item in page.get("ResourceDescriptions", []):
            if json.loads(item.get("Properties") or "{}").get("Description") == marker:
                found.append(item["Identifier"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An agent space desired state without its required Name is refused at once with the model
    validation error and creates nothing; the same state with a Name is accepted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-securityagent-agentspace.html
    """
    cc = ctx.client("cloudcontrol")
    marker = ctx.unique_name("sim2real-behav-nameless-")

    code, message = _rejection(
        lambda: cc.create_resource(
            TypeName=KIND, DesiredState=json.dumps({"Description": marker}), ClientToken=str(uuid.uuid4())
        )
    )
    expected = "Model validation failed (#: required key [Name] not found)"
    assert (code, message) == ("ValidationException", expected), (
        f"a nameless agent space gave {(code, message)!r}, expected ('ValidationException', {expected!r})"
    )
    assert _spaces_described(cc, marker) == [], "the refused desired state still produced an agent space"

    name = ctx.unique_name("sim2real-behav-named-")
    started = cc.create_resource(
        TypeName=KIND,
        DesiredState=json.dumps({"Name": name, "Description": marker}),
        ClientToken=str(uuid.uuid4()),
    )["ProgressEvent"]
    ctx.on_cleanup(lambda t=started["RequestToken"]: _undo_create(cc, ctx, t))
    done = _finish(cc, ctx, started["RequestToken"])
    assert done.get("OperationStatus") == "SUCCESS", f"the named control was not created: {done!r}"
    props = json.loads(cc.get_resource(TypeName=KIND, Identifier=done["Identifier"])["ResourceDescription"]["Properties"])
    assert (props.get("Name"), props.get("Description")) == (name, marker), (
        f"the control reads back Name/Description {(props.get('Name'), props.get('Description'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
