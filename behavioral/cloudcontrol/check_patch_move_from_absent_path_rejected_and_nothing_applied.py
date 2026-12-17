"""patch-move-from-absent-path-rejected-and-nothing-applied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-move-from-absent-path-rejected-and-nothing-applied"
GROUP = "patch-semantics"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
ENDINGS = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
TOKEN_FORM = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _await_end(cc, progress: dict, what: str) -> dict:
    """Poll the request named in ``progress`` until it leaves the in-flight states (180 s cap)."""
    token = progress["RequestToken"]
    assert isinstance(token, str) and TOKEN_FORM.fullmatch(token), (
        f"{what}: the RequestToken {token!r} breaks the model's pattern"
    )
    stop_at = time.monotonic() + 180
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in ENDINGS:
            return event
        if time.monotonic() > stop_at:
            raise AssertionError(f"{what} did not end within 180 s: {event!r}")
        time.sleep(2)


def _delete_group(cc, name: str) -> None:
    """Remove the log group via Cloud Control; it counts as removed only if found absent."""
    try:
        progress = cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    end = _await_end(cc, progress, f"delete of {name}")
    if end["OperationStatus"] != "SUCCESS" and end.get("ErrorCode") != "NotFound":
        raise AssertionError(f"delete of {name!r} ended {end!r}")


def _state(cc, name: str) -> dict:
    found = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]
    return json.loads(found["Properties"])


def _tag_map(model: dict) -> dict:
    return {t["Key"]: t.get("Value") for t in model.get("Tags", [])}


def _until(cc, name: str, tags_wanted: dict) -> dict:
    """Read the group until its tags map equals ``tags_wanted``; return that model (60 s cap)."""
    stop_at = time.monotonic() + 60
    while True:
        model = _state(cc, name)
        if _tag_map(model) == tags_wanted:
            return model
        if time.monotonic() > stop_at:
            raise AssertionError(f"{name!r} reads tags {_tag_map(model)!r}, wanted {tags_wanted!r}")
        time.sleep(2)


def _rejection(fn) -> tuple:
    """The (Code, Message) ``fn`` is refused with; an accepted request fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the update was accepted: {accepted!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A move from a tag member that does not exist leaves the tag without a string Key: the whole
    document is refused and none of its later operations apply, while moving the present member
    applies every operation.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-ccmove-")
    desired = {
        "LogGroupName": name,
        "RetentionInDays": 1,
        "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "stage", "Value": "blue"}],
    }
    progress = cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(desired))[
        "ProgressEvent"]
    ctx.on_cleanup(lambda: _delete_group(cc, name))
    created = _await_end(cc, progress, f"create of {name}")
    assert created["OperationStatus"] == "SUCCESS", f"create of {name!r} ended {created!r}"
    model = _until(cc, name, {"sim2real": CHECK, "stage": "blue"})
    at = [i for i, t in enumerate(model["Tags"]) if t["Key"] == "stage"][0]

    def doc(source: str) -> str:
        return json.dumps([
            {"op": "move", "from": f"/Tags/{at}/{source}", "path": f"/Tags/{at}/Key"},
            {"op": "add", "path": f"/Tags/{at}/Value", "value": "moved"},
            {"op": "replace", "path": "/RetentionInDays", "value": 3},
        ])

    got = _rejection(lambda: cc.update_resource(
        TypeName=LOG_GROUP, Identifier=name, PatchDocument=doc("Owner")))
    want = ("ValidationException", "'Key' in tag must be a non-null string.")
    assert got == want, f"moving from an absent member: expected {want!r}, got {got!r}"
    after = _state(cc, name)
    assert (_tag_map(after), after.get("RetentionInDays")) == (
        {"sim2real": CHECK, "stage": "blue"}, 1), (
        f"the refused document still changed the group: tags {_tag_map(after)!r}, "
        f"RetentionInDays {after.get('RetentionInDays')!r}"
    )

    # Legal neighbour: the same document moving the Value member that exists.
    end = _await_end(cc, cc.update_resource(
        TypeName=LOG_GROUP, Identifier=name, PatchDocument=doc("Value"))["ProgressEvent"],
        "move from the present member")
    assert end["OperationStatus"] == "SUCCESS", f"moving the present member ended {end!r}"
    moved = _until(cc, name, {"sim2real": CHECK, "blue": "moved"})
    assert moved.get("RetentionInDays") == 3, (
        f"after the accepted document RetentionInDays reads {moved.get('RetentionInDays')!r}, "
        f"expected 3"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
