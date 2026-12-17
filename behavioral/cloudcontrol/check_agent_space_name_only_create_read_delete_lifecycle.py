"""agent-space-name-only-create-read-delete-lifecycle."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "agent-space-name-only-create-read-delete-lifecycle"
GROUP = "lifecycle"
SERVICES = ["cloudcontrol"]

TYPE = "AWS::SecurityAgent::AgentSpace"
DONE = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}
ISO_8601 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})$")
AGENT_SPACE_ID = re.compile(r"as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
READ_BACK = {"AgentSpaceId", "Name", "CreatedAt", "UpdatedAt", "IntegratedResources", "TargetDomainIds", "Tags"}
TOKEN_TAIL = re.compile(r"^(?P<head>.*) \(HandlerErrorCode: NotFound, RequestToken: (?P<token>[-A-Za-z0-9+/=]+)\)$")


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 20))


def _settle(cc, ctx, token: str, cap_s: float = 240.0) -> dict:
    """The request's ProgressEvent once it leaves PENDING and IN_PROGRESS."""
    stop = time.monotonic() + _budget(ctx, 30, cap_s)
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event.get("OperationStatus") in DONE:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event.get('OperationStatus')!r} at the deadline: {event!r}")
        time.sleep(2)


def _remove(cc, ctx, create_token: str) -> None:
    """Delete whatever the create request made, and wait until the delete settles."""
    event = _settle(cc, ctx, create_token, cap_s=120)
    ident = event.get("Identifier")
    if not ident:
        return
    try:
        token = cc.delete_resource(TypeName=TYPE, Identifier=ident)["ProgressEvent"]["RequestToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    gone = _settle(cc, ctx, token, cap_s=120)
    if gone.get("OperationStatus") != "SUCCESS" and gone.get("ErrorCode") != "NotFound":
        raise AssertionError(f"agent space teardown did not succeed: {gone!r}")


def _refusal(fn) -> tuple[str, str]:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {got!r}")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An agent space created from a Name alone settles to SUCCESS with a generated AgentSpaceId,
    reads back with that Name and its read-only timestamps, and is not found once deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-securityagent-agentspace.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-behav-space-")

    started = cc.create_resource(
        TypeName=TYPE, DesiredState=json.dumps({"Name": name}), ClientToken=str(uuid.uuid4())
    )["ProgressEvent"]
    token = started["RequestToken"]
    ctx.on_cleanup(lambda t=token: _remove(cc, ctx, t))
    assert started.get("Operation") == "CREATE", f"create answered Operation {started.get('Operation')!r}"
    assert started.get("OperationStatus") in ("PENDING", "IN_PROGRESS", "SUCCESS"), (
        f"create answered OperationStatus {started.get('OperationStatus')!r}"
    )

    created = _settle(cc, ctx, token)
    assert created.get("OperationStatus") == "SUCCESS", f"create did not succeed: {created!r}"
    assert created.get("TypeName") == TYPE, f"terminal event TypeName {created.get('TypeName')!r}"
    ident = created.get("Identifier", "")
    assert AGENT_SPACE_ID.fullmatch(ident or ""), f"Identifier is not as-<uuid>: {ident!r}"
    assert ident != name, "the primary identifier is the generated AgentSpaceId, not the Name"

    desc = cc.get_resource(TypeName=TYPE, Identifier=ident)["ResourceDescription"]
    assert desc.get("Identifier") == ident, f"GetResource Identifier {desc.get('Identifier')!r} != {ident!r}"
    props = json.loads(desc["Properties"])
    assert props.get("Name") == name, f"Properties.Name is {props.get('Name')!r}, expected {name!r}"
    assert props.get("AgentSpaceId") == ident, (
        f"Properties.AgentSpaceId {props.get('AgentSpaceId')!r} is not the request Identifier {ident!r}"
    )
    for stamp in ("CreatedAt", "UpdatedAt"):
        assert ISO_8601.match(str(props.get(stamp, ""))), f"{stamp} is not ISO 8601: {props.get(stamp)!r}"
    assert set(props) == READ_BACK, f"Properties keys {sorted(props)!r}, expected {sorted(READ_BACK)!r}"
    unset = {key: props[key] for key in ("IntegratedResources", "TargetDomainIds", "Tags")}
    assert unset == {"IntegratedResources": [], "TargetDomainIds": [], "Tags": []}, (
        f"properties the desired state left out read back as {unset!r}, expected empty lists"
    )

    deleting = cc.delete_resource(TypeName=TYPE, Identifier=ident)["ProgressEvent"]
    assert deleting.get("Operation") == "DELETE", f"delete answered Operation {deleting.get('Operation')!r}"
    deleted = _settle(cc, ctx, deleting["RequestToken"])
    assert deleted.get("OperationStatus") == "SUCCESS", f"delete did not succeed: {deleted!r}"
    assert deleted.get("Identifier") == ident, f"delete event Identifier {deleted.get('Identifier')!r}"

    code, message = _refusal(lambda: cc.get_resource(TypeName=TYPE, Identifier=ident))
    tail = TOKEN_TAIL.match(message)
    assert tail, f"not-found message lacks its handler tail: {message!r}"
    expected = (
        f"{TYPE} Handler returned status FAILED: Resource of type '{TYPE}' with identifier '{ident}'"
        " was not found."
        f" (HandlerErrorCode: NotFound, RequestToken: {tail.group('token')})"
    )
    assert (code, message) == ("ResourceNotFoundException", expected), (
        f"reading the deleted agent space gave {(code, message)!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
