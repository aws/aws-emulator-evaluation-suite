"""add-tags-value-outside-character-set-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-value-outside-character-set-rejected"
GROUP = "parameter-store-tags"
SERVICES = ["ssm"]

# Letters (any script), spaces, digits and every punctuation mark the tag value grammar admits.
_LEGAL = "Café 42 _.:/=+-@"
_ILLEGAL = "cost#42"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _write(fn, attempts: int = 6):
    """Run a Parameter Store write, backing off while the service answers TooManyUpdates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as err:
            if err.response["Error"]["Code"] != "TooManyUpdates" or attempt == attempts - 1:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _forget(ssm, name: str):
    """Cleanup deleting parameter ``name``; only ParameterNotFound counts as already gone."""

    def drop() -> None:
        try:
            ssm.delete_parameter(Name=name)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ParameterNotFound":
                raise

    return drop


def _tag_map(ssm, name: str) -> dict:
    listed = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {t["Key"]: t["Value"] for t in listed}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """AddTagsToResource stores a tag value using every admitted character class, and refuses a
    value carrying '#', which the grammar excludes, without storing any tag of that request.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-tagchars") + "/target"

    ctx.on_cleanup(_forget(ssm, name))
    _write(lambda: ssm.put_parameter(
        Name=name, Value="tagged", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]))

    _write(lambda: ssm.add_tags_to_resource(
        ResourceType="Parameter", ResourceId=name, Tags=[{"Key": "legal", "Value": _LEGAL}]))
    after_legal = _tag_map(ssm, name)
    assert after_legal == {"sim2real": CHECK, "legal": _LEGAL}, (
        f"ListTagsForResource returned {after_legal!r} after tagging with {_LEGAL!r}"
    )

    code, message = _refusal(lambda: ssm.add_tags_to_resource(
        ResourceType="Parameter",
        ResourceId=name,
        Tags=[{"Key": "companion", "Value": "fine"}, {"Key": "illegal", "Value": _ILLEGAL}],
    ))
    expected = (
        "1 validation error detected: Value at 'tags.2.member.value' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: "
        "^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"a tag value {_ILLEGAL!r} answered {code!r}: {message!r}"
    )
    after_refusal = _tag_map(ssm, name)
    assert after_refusal == after_legal, (
        f"the refused request changed the tags from {after_legal!r} to {after_refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
