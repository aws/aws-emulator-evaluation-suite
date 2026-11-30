"""add-tags-to-parameter-value-over-256-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-parameter-value-over-256-rejected"
GROUP = "parameter-tagging"
SERVICES = ["ssm"]


def _rejection(call):
    """The (code, message) pair ``call`` is refused with; acceptance fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a 257-character tag value was accepted: {out!r}")


def _delete_param(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _tag_map(ssm, name):
    listed = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {t["Key"]: t["Value"] for t in listed}


def _await_tags(ssm, name, want):
    """Re-read the parameter's tags until ``want`` is a subset of them."""
    seen = {}
    for attempt in range(8):
        seen = _tag_map(ssm, name)
        if all(seen.get(k) == v for k, v in want.items()):
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"tags {sorted(want)!r} never all read back; the parameter has {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A parameter tag value may be empty or 256 characters long; one of 257 characters is
    refused with ValidationException and the tag is not written.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-tv-") + "/tagged"
    ssm.put_parameter(
        Name=name, Value="tag-target", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_param(ssm, name))

    full = "v" * 256
    ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name,
        Tags=[{"Key": "at-limit", "Value": full}, {"Key": "blank", "Value": ""}],
    )
    seen = _await_tags(ssm, name, {"at-limit": full, "blank": ""})

    over = "v" * 257
    code, message = _rejection(
        lambda: ssm.add_tags_to_resource(
            ResourceType="Parameter", ResourceId=name, Tags=[{"Key": "past-limit", "Value": over}]
        )
    )
    assert code == "ValidationException", f"a 257-character value gave {code!r}: {message!r}"
    assert message == (
        "1 validation error detected: Value at 'tags.1.member.value' failed to satisfy "
        "constraint: Member must have length less than or equal to 256"
    ), f"a 257-character value gave message {message!r}"

    # The refused tag is absent and the accepted ones are untouched.
    after = _tag_map(ssm, name)
    assert "past-limit" not in after, f"the refused tag was stored anyway: {after.get('past-limit')!r}"
    assert after == seen, f"tags changed across a refused call: {seen!r} became {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
