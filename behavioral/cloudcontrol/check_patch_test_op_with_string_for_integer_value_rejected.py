"""patch-test-op-with-string-for-integer-value-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-test-op-with-string-for-integer-value-rejected"
GROUP = "patch-document"
SERVICES = ["cloudcontrol"]

LOGS_TYPE = "AWS::Logs::LogGroup"
_OVER = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _until_over(ctx, cc, token: str, ceiling_s: float = 120.0) -> dict:
    """Poll a request to a terminal OperationStatus before a bounded deadline, else raise."""
    left = ctx.time_left()
    cap_s = ceiling_s if left is None else max(5.0, min(ceiling_s, left - 30.0))
    stop = time.monotonic() + cap_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _OVER:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request remained {event['OperationStatus']!r} for {cap_s:.0f}s")
        time.sleep(2)


def _delete_group(ctx, cc, name: str):
    """Cleanup removing the log group through Cloud Control; only not-found counts as gone."""

    def undo() -> None:
        try:
            token = cc.delete_resource(TypeName=LOGS_TYPE, Identifier=name)[
                "ProgressEvent"]["RequestToken"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _until_over(ctx, cc, token, ceiling_s=50.0)
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"log group delete ended as {event!r}")

    return undo


def _refused(fn) -> tuple[str, str]:
    """(Code, Message) of a refused call; a call that is accepted raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the patch was accepted although it should be refused: {answer!r}")


def _retention(cc, name: str):
    props = json.loads(cc.get_resource(TypeName=LOGS_TYPE, Identifier=name)[
        "ResourceDescription"]["Properties"])
    return props.get("RetentionInDays")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A JSON Patch `test` comparing integer RetentionInDays 3 with the string "3" fails, as JSON
    equality includes type, so the whole update is refused and nothing changes; the integer passes.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cctype-")

    started = cc.create_resource(TypeName=LOGS_TYPE, DesiredState=json.dumps({
        "LogGroupName": name, "RetentionInDays": 3,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }))
    ctx.on_cleanup(_delete_group(ctx, cc, name))
    made = _until_over(ctx, cc, started["ProgressEvent"]["RequestToken"])
    assert made["OperationStatus"] == "SUCCESS", f"log group create did not succeed: {made!r}"
    assert _retention(cc, name) == 3, "the log group did not start with RetentionInDays 3"

    stringly = json.dumps([
        {"op": "test", "path": "/RetentionInDays", "value": "3"},
        {"op": "replace", "path": "/RetentionInDays", "value": 60},
    ])
    got = _refused(lambda: cc.update_resource(
        TypeName=LOGS_TYPE, Identifier=name, PatchDocument=stringly))
    assert got == ("ValidationException", "[TEST Operation] value mismatch"), (
        f"a test whose value is the string form of the integer gave {got!r}"
    )
    assert _retention(cc, name) == 3, "the replace behind the refused test changed RetentionInDays"

    typed = json.dumps([
        {"op": "test", "path": "/RetentionInDays", "value": 3},
        {"op": "replace", "path": "/RetentionInDays", "value": 60},
    ])
    applied = cc.update_resource(TypeName=LOGS_TYPE, Identifier=name, PatchDocument=typed)
    done = _until_over(ctx, cc, applied["ProgressEvent"]["RequestToken"])
    assert done["OperationStatus"] == "SUCCESS", f"the integer-valued test patch failed: {done!r}"
    final = _retention(cc, name)
    assert final == 60, f"after the matching test RetentionInDays should be 60, read {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
