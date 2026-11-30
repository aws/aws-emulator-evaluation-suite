"""add-tags-to-parameter-key-length-bounds-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-to-parameter-key-length-bounds-rejected"
GROUP = "parameter-tagging"
SERVICES = ["ssm"]

# Without this the SDK itself refuses an empty key before the request is sent.
_UNCHECKED = Config(parameter_validation=False)


def _error_of(call):
    """Return (code, message) of the refusal; an accepted call raises AssertionError."""
    try:
        res = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a tag key outside 1..128 characters was accepted: {res!r}")


def _cleanup_parameter(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _keys(ssm, name):
    reply = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)
    return sorted(t["Key"] for t in reply["TagList"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A parameter tag key of 128 characters is stored, while an empty key and a 129-character
    key are each refused with ValidationException naming the bound and leave the tags unchanged.
    """
    ssm = ctx.client("ssm", config=_UNCHECKED)
    name = "/" + ctx.unique_name("sim2real-tk-") + "/keyed"
    ssm.put_parameter(
        Name=name, Value="key-bounds", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _cleanup_parameter(ssm, name))

    widest = "k" * 128
    ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name, Tags=[{"Key": widest, "Value": "ok"}]
    )
    want = sorted(["sim2real", widest])
    keys = []
    for attempt in range(8):
        keys = _keys(ssm, name)
        if keys == want:
            break
        time.sleep(min(2 ** attempt, 8))
    assert keys == want, f"after tagging with a 128-character key the keys are {keys!r}"

    cases = (
        ("", "Member must have length greater than or equal to 1"),
        ("k" * 129, "Member must have length less than or equal to 128"),
    )
    for key, constraint in cases:
        code, message = _error_of(
            lambda k=key: ssm.add_tags_to_resource(
                ResourceType="Parameter", ResourceId=name, Tags=[{"Key": k, "Value": "no"}]
            )
        )
        assert code == "ValidationException", (
            f"a {len(key)}-character tag key gave {code!r}: {message!r}"
        )
        assert message == (
            "1 validation error detected: Value at 'tags.1.member.key' failed to "
            f"satisfy constraint: {constraint}"
        ), f"a {len(key)}-character tag key gave message {message!r}"

    after = _keys(ssm, name)
    assert after == want, f"refused keys changed the tag set to {after!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
