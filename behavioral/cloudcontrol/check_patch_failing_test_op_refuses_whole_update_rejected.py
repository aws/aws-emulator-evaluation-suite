"""patch-failing-test-op-refuses-whole-update-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-failing-test-op-refuses-whole-update-rejected"
GROUP = "patch-document"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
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


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of a call that must be refused; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but was accepted: {result!r}")


def _update_tokens(cc, name: str) -> set[str]:
    pages = cc.get_paginator("list_resource_requests").paginate(
        ResourceRequestStatusFilter={"Operations": ["UPDATE"]}
    )
    return {e["RequestToken"] for page in pages for e in page["ResourceRequestStatusSummaries"]
            if e.get("TypeName") == LOG_GROUP and e.get("Identifier") == name}


def _poll_update_tokens(ctx, cc, name: str, wanted: str) -> set[str]:
    """The UPDATE request tokens listed for ``name``, read until ``wanted`` is among them."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    while True:
        tokens = _update_tokens(cc, name)
        if wanted in tokens:
            return tokens
        if time.monotonic() > deadline:
            raise AssertionError(f"the applied UPDATE never listed in {cap:.0f}s; saw {len(tokens)}")
        time.sleep(2)


def _state(cc, name: str) -> dict:
    described = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]
    assert described["Identifier"] == name, f"GetResource answered for {described['Identifier']!r}"
    return json.loads(described["Properties"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A patch whose `test` op does not match the current value is refused whole with
    ValidationException, so its later `replace` is never applied; the same patch testing the
    actual value applies the replace.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cc-testop-")

    created = cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps({
        "LogGroupName": name,
        "RetentionInDays": 7,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    ctx.on_cleanup(_drop(ctx, cc, LOG_GROUP, name))
    made = _settle(ctx, cc, created["ProgressEvent"]["RequestToken"])
    assert made["OperationStatus"] == "SUCCESS", f"setup create did not succeed: {made!r}"
    assert _state(cc, name)["RetentionInDays"] == 7, "the log group did not start at 7 days"

    stale = json.dumps([
        {"op": "test", "path": "/RetentionInDays", "value": 14},
        {"op": "replace", "path": "/RetentionInDays", "value": 30},
    ])
    got = _refusal(lambda: cc.update_resource(TypeName=LOG_GROUP, Identifier=name, PatchDocument=stale))
    assert got == ("ValidationException", "[TEST Operation] value mismatch", 400), (
        f"a mismatching test op must refuse the request, got {got!r}"
    )

    after_refusal = _state(cc, name)
    assert after_refusal["RetentionInDays"] == 7, (
        f"the replace behind a failed test was applied: RetentionInDays="
        f"{after_refusal.get('RetentionInDays')!r}, expected 7"
    )
    current = json.dumps([
        {"op": "test", "path": "/RetentionInDays", "value": 7},
        {"op": "replace", "path": "/RetentionInDays", "value": 30},
    ])
    accepted = cc.update_resource(TypeName=LOG_GROUP, Identifier=name, PatchDocument=current)
    done = _settle(ctx, cc, accepted["ProgressEvent"]["RequestToken"])
    assert (done["OperationStatus"], done["Operation"]) == ("SUCCESS", "UPDATE"), (
        f"the patch testing the actual value did not apply: {done!r}"
    )
    final = _state(cc, name)
    assert final["RetentionInDays"] == 30, (
        f"after the matching test the replace should hold 30, got {final.get('RetentionInDays')!r}"
    )

    control_token = accepted["ProgressEvent"]["RequestToken"]
    recorded = _poll_update_tokens(ctx, cc, name, control_token)
    assert recorded == {control_token}, (
        f"only the applied patch should be an UPDATE request; {len(recorded)} recorded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
