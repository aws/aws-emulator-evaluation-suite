"""untag-resource-accepts-more-than-fifty-keys."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "untag-resource-accepts-more-than-fifty-keys"
GROUP = "tagging"
SERVICES = ["iotdeviceadvisor"]

_LIMIT = 50
_ID = re.compile(r"^[a-z0-9]{12}$")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UntagResource accepts 51 tag keys in one request, beyond the 50 the API reference lists,
    and removes exactly the named tags that exist while a tag it does not name stays.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdeviceadvisor_UntagResource.html
    """
    da = ctx.client("iotdeviceadvisor")
    iam = ctx.client("iam")
    role_arn = _permission_role(ctx, iam)

    extra = {f"label-{i:02d}": f"value-{i:02d}" for i in range(_LIMIT - 1)}
    initial = {"sim2real": CHECK, **extra}
    created = da.create_suite_definition(
        suiteDefinitionConfiguration={
            "suiteDefinitionName": ctx.unique_name("sim2real-da-untag-"),
            "rootGroup": "",
            "devicePermissionRoleArn": role_arn,
            "intendedForQualification": True,
        },
        tags=initial,
    )
    suite_id, arn = created["suiteDefinitionId"], created["suiteDefinitionArn"]
    ctx.on_cleanup(_teardown(lambda: da.delete_suite_definition(suiteDefinitionId=suite_id),
                             "ResourceNotFoundException"))
    assert isinstance(suite_id, str) and _ID.match(suite_id), (
        f"the suite id should be 12 lower-case letters or digits, got shape {_shape(suite_id)!r}"
    )
    want_arn = re.compile(rf"^arn:aws[a-z-]*:iotdeviceadvisor:{re.escape(ctx.region)}:"
                          rf"{re.escape(ctx.account)}:suitedefinition/{re.escape(suite_id)}$")
    assert isinstance(arn, str) and want_arn.match(arn), (
        f"the suite ARN should name the region, account and suite id, got shape {_shape(arn)!r}"
    )

    held = _tags_until(ctx, da, arn, initial)
    assert held == initial, f"the suite should hold its {len(initial)} creation tags, got {len(held)}"

    keys = sorted(extra) + ["label-absent-a", "label-absent-b"]
    assert len(keys) == _LIMIT + 1
    da.untag_resource(resourceArn=arn, tagKeys=keys)

    remaining = _tags_until(ctx, da, arn, {"sim2real": CHECK})
    assert remaining == {"sim2real": CHECK}, (
        f"untagging {len(keys)} keys should leave only the tag not named, got "
        f"{len(remaining)} tag(s): {sorted(remaining)[:5]!r}"
    )


def _shape(value) -> str:
    """A value with letters and digits masked, so a message shows its form but no identifier."""
    if not isinstance(value, str):
        return type(value).__name__
    return re.sub(r"[0-9]", "9", re.sub(r"[A-Za-z]", "a", value))


def _tags_until(ctx, da, arn: str, want: dict) -> dict:
    """The suite's tags, polled until they equal ``want`` or a short deadline passes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        got = da.list_tags_for_resource(resourceArn=arn).get("tags", {})
        if got == want or time.monotonic() > deadline:
            return got
        time.sleep(2.0)


def _permission_role(ctx, iam) -> str:
    """A role that Device Advisor may assume, with no permissions of its own."""
    name = ctx.unique_name("sim2real-da-untag-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "iotdeviceadvisor.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
