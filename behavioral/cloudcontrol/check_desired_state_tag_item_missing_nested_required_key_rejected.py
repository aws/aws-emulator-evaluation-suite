"""desired-state-tag-item-missing-nested-required-key-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "desired-state-tag-item-missing-nested-required-key-rejected"
GROUP = "schema-validation"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
_DONE = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but was accepted: {result!r}")


def _not_found_text(message: str, name: str) -> str:
    """The handler's not-found text, naming the group by its primary-identifier JSON and ending
    in the per-call request token it carries."""
    as_json = json.dumps({"/properties/LogGroupName": name}, separators=(",", ":"))
    head = (f"{LOG_GROUP} Handler returned status FAILED: Resource of type '{LOG_GROUP}' "
            f"with identifier '{as_json}' was not found. (HandlerErrorCode: NotFound, RequestToken: ")
    token = message[len(head):-1] if message.startswith(head) else ""
    assert re.fullmatch(_UUID, token), f"not-found text does not end in a request token: {message!r}"
    return f"{head}{token})"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DesiredState whose Tags item omits the schema-required nested key Value is refused with
    ValidationException naming #/Tags/0, and no log group is created; the same state with Value
    succeeds and its tag reads back.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-create.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cc-nestreq-")
    ctx.on_cleanup(_drop(ctx, cc, LOG_GROUP, name))

    partial = json.dumps({"LogGroupName": name, "Tags": [{"Key": "sim2real"}]})
    got = _refusal(lambda: cc.create_resource(TypeName=LOG_GROUP, DesiredState=partial))
    assert got == ("ValidationException",
                   "Model validation failed (#/Tags/0: required key [Value] not found)"), (
        f"a tag item without Value must fail schema validation, got {got!r}"
    )

    code, message = _refusal(lambda: cc.get_resource(TypeName=LOG_GROUP, Identifier=name))
    assert (code, message) == ("ResourceNotFoundException", _not_found_text(message, name)), (
        f"the refused create must leave no log group, GetResource gave {(code, message)!r}"
    )

    complete = json.dumps({"LogGroupName": name, "Tags": [{"Key": "sim2real", "Value": CHECK}]})
    created = cc.create_resource(TypeName=LOG_GROUP, DesiredState=complete)
    done = _settle(ctx, cc, created["ProgressEvent"]["RequestToken"])
    assert (done["OperationStatus"], done.get("Identifier")) == ("SUCCESS", name), (
        f"the same state with the nested Value should create the group: {done!r}"
    )
    described = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]
    props = json.loads(described["Properties"])
    assert props.get("Tags") == [{"Key": "sim2real", "Value": CHECK}], (
        f"the created group's tags read back as {props.get('Tags')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
