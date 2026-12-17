"""patch-copy-reads-the-value-an-earlier-replace-wrote."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-copy-reads-the-value-an-earlier-replace-wrote"
GROUP = "patch-semantics"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
FINAL = ("SUCCESS", "FAILED", "CANCEL_COMPLETE")
REQUEST_TOKEN = re.compile(r"[-A-Za-z0-9+/=]{1,128}")


def _settled(cc, event: dict, label: str) -> dict:
    """Follow a request from its first ProgressEvent to a terminal OperationStatus (180 s cap)."""
    token = event["RequestToken"]
    assert isinstance(token, str) and REQUEST_TOKEN.fullmatch(token), (
        f"{label}: RequestToken {token!r} is outside the model's pattern"
    )
    give_up = time.monotonic() + 180
    while True:
        now = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if now["OperationStatus"] in FINAL:
            return now
        if time.monotonic() > give_up:
            raise AssertionError(f"{label} still {now['OperationStatus']!r} after 180 s")
        time.sleep(2)


def _remove_group(cc, name: str) -> None:
    """Delete the group through Cloud Control; only a group already gone is accepted as done."""
    try:
        first = cc.delete_resource(TypeName=LOG_GROUP, Identifier=name)["ProgressEvent"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    last = _settled(cc, first, f"deleting {name}")
    if last["OperationStatus"] == "SUCCESS" or last.get("ErrorCode") == "NotFound":
        return
    raise AssertionError(f"deleting {name!r} ended {last!r}")


def _tags(cc, name: str) -> list:
    """The group's Tags array in the order the current resource state lists it."""
    desc = cc.get_resource(TypeName=LOG_GROUP, Identifier=name)["ResourceDescription"]
    return json.loads(desc["Properties"]).get("Tags", [])


def _tags_become(cc, name: str, wanted: dict) -> dict:
    """Read the group's tags until they equal ``wanted`` as a key/value map (60 s cap)."""
    give_up = time.monotonic() + 60
    while True:
        seen = {t["Key"]: t["Value"] for t in _tags(cc, name)}
        if seen == wanted:
            return seen
        if time.monotonic() > give_up:
            raise AssertionError(f"tags of {name!r} read {seen!r}, expected {wanted!r}")
        time.sleep(2)


def _slot(tag_list: list, key: str) -> int:
    """Index of the tag ``key`` in the current state; the array has no fixed insertion order."""
    found = [i for i, t in enumerate(tag_list) if t["Key"] == key]
    assert len(found) == 1, f"tag {key!r} appears at {found!r} in {tag_list!r}"
    return found[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Patch operations apply in document order: a copy placed after a replace copies the value the
    replace wrote, and the same copy placed before it copies the value the resource held.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-update.html
    """
    cc = ctx.client("cloudcontrol")
    name = ctx.unique_name("sim2real-cccopy-")
    initial = [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "stage", "Value": "blue"},
        {"Key": "lane", "Value": "red"},
    ]
    started = cc.create_resource(TypeName=LOG_GROUP, DesiredState=json.dumps(
        {"LogGroupName": name, "RetentionInDays": 1, "Tags": initial}))["ProgressEvent"]
    ctx.on_cleanup(lambda: _remove_group(cc, name))
    made = _settled(cc, started, f"creating {name}")
    assert made["OperationStatus"] == "SUCCESS", f"creating {name!r} ended {made!r}"
    _tags_become(cc, name, {"sim2real": CHECK, "stage": "blue", "lane": "red"})

    now = _tags(cc, name)
    stage, lane = _slot(now, "stage"), _slot(now, "lane")
    replace_then_copy = [
        {"op": "replace", "path": f"/Tags/{stage}/Value", "value": "green"},
        {"op": "copy", "from": f"/Tags/{stage}/Value", "path": f"/Tags/{lane}/Value"},
    ]
    first = _settled(cc, cc.update_resource(
        TypeName=LOG_GROUP, Identifier=name, PatchDocument=json.dumps(replace_then_copy)
    )["ProgressEvent"], "replace then copy")
    assert (first["OperationStatus"], first["Operation"]) == ("SUCCESS", "UPDATE"), (
        f"replace then copy ended {first!r}"
    )
    _tags_become(cc, name, {"sim2real": CHECK, "stage": "green", "lane": "green"})

    now = _tags(cc, name)
    stage, lane = _slot(now, "stage"), _slot(now, "lane")
    # lane is reset first so the copy below has a value of its own to overwrite.
    reset = [{"op": "replace", "path": f"/Tags/{lane}/Value", "value": "red"}]
    reset_end = _settled(cc, cc.update_resource(
        TypeName=LOG_GROUP, Identifier=name, PatchDocument=json.dumps(reset)
    )["ProgressEvent"], "lane reset")
    assert reset_end["OperationStatus"] == "SUCCESS", f"resetting lane ended {reset_end!r}"
    _tags_become(cc, name, {"sim2real": CHECK, "stage": "green", "lane": "red"})

    now = _tags(cc, name)
    stage, lane = _slot(now, "stage"), _slot(now, "lane")
    copy_then_replace = [
        {"op": "copy", "from": f"/Tags/{stage}/Value", "path": f"/Tags/{lane}/Value"},
        {"op": "replace", "path": f"/Tags/{stage}/Value", "value": "amber"},
    ]
    second = _settled(cc, cc.update_resource(
        TypeName=LOG_GROUP, Identifier=name, PatchDocument=json.dumps(copy_then_replace)
    )["ProgressEvent"], "copy then replace")
    assert second["OperationStatus"] == "SUCCESS", f"copy then replace ended {second!r}"
    final = _tags_become(cc, name, {"sim2real": CHECK, "stage": "amber", "lane": "green"})
    assert final["lane"] != final["stage"], (
        f"the copy placed before the replace picked up the replaced value: {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
