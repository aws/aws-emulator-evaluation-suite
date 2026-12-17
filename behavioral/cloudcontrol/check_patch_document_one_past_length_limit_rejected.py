"""patch-document-one-past-length-limit-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-document-one-past-length-limit-rejected"
GROUP = "limits"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
PATCH_MAX = 262144
OVER_LIMIT = (
    "ValidationException",
    "1 validation error detected: Value at 'patchDocument' failed to satisfy constraint: "
    "Member must have length less than or equal to 262144",
)


def _outcome(cc, token: str) -> dict:
    """Poll request ``token`` to a terminal status, for at most 150 s."""
    give_up = time.monotonic() + 150
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in ("SUCCESS", "FAILED", "CANCEL_COMPLETE"):
            return event
        if time.monotonic() > give_up:
            raise AssertionError(f"request stuck at {event['OperationStatus']!r} for 150 s")
        time.sleep(2)


def _delete_group(cc, name: str):
    """A cleanup deleting log group ``name`` through Cloud Control; absent counts as deleted."""

    def go() -> None:
        try:
            token = cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"][
                "RequestToken"
            ]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        event = _outcome(cc, token)
        if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
            raise AssertionError(f"log group delete ended {event!r}")

    return go


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` meets; an accepted call raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, answering {reply!r}")


def _retention(cc, name: str):
    """RetentionInDays as GetResource reports it for log group ``name``."""
    props = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]["Properties"]
    return json.loads(props).get("RetentionInDays")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateResource caps PatchDocument at 262144 characters: one more is refused with nothing
    applied, and the same patch padded to exactly the cap is accepted and applied.
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cc-patchlen-")

    made = _outcome(cc, cc.create_resource(
        TypeName=LOG_GROUP,
        DesiredState=json.dumps({"LogGroupName": name, "RetentionInDays": 1}),
    )["ProgressEvent"]["RequestToken"])
    ctx.on_cleanup(_delete_group(cc, name))
    assert made["OperationStatus"] == "SUCCESS", f"the log group create ended {made!r}"
    assert _retention(cc, name) == 1, "the new log group does not read RetentionInDays 1"

    # Trailing whitespace keeps the document valid JSON at any length.
    patch = json.dumps([{"op": "replace", "path": "/RetentionInDays", "value": 3}])
    at_cap = patch.ljust(PATCH_MAX)
    one_over = patch.ljust(PATCH_MAX + 1)
    assert (len(at_cap), len(one_over)) == (PATCH_MAX, PATCH_MAX + 1), "padding went wrong"

    got = _refused(lambda: cc.update_resource(
        TypeName=LOG_GROUP, Identifier=name, PatchDocument=one_over
    ))
    assert got == OVER_LIMIT, f"a {PATCH_MAX + 1}-character patch answered {got!r}"
    unchanged = _retention(cc, name)
    assert unchanged == 1, (
        f"after the refused patch RetentionInDays reads {unchanged!r}, expected it still 1"
    )

    accepted = cc.update_resource(TypeName=LOG_GROUP, Identifier=name, PatchDocument=at_cap)
    applied = _outcome(cc, accepted["ProgressEvent"]["RequestToken"])
    assert (applied["OperationStatus"], applied.get("Identifier")) == ("SUCCESS", name), (
        f"the {PATCH_MAX}-character patch ended {applied['OperationStatus']!r} "
        f"for {applied.get('Identifier')!r}"
    )
    now = _retention(cc, name)
    assert now == 3, f"after the at-cap patch RetentionInDays reads {now!r}, expected 3"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
