"""remove-tags-key-over-128-chars-rejected-and-batch-kept."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-tags-key-over-128-chars-rejected-and-batch-kept"
GROUP = "parameter-tagging"
SERVICES = ["ssm"]

# A tag key at the documented 128-character ceiling, and one character past it.
_LONGEST = "edge-" + "k" * 123
_TOO_LONG = _LONGEST + "z"


def _refusal(call):
    """(code, message) of the ClientError ``call()`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted when a refusal was expected: {answer!r}")


def _drop(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the codes meaning it is already gone."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _tag_map(ssm, name):
    listed = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {t["Key"]: t["Value"] for t in listed}


def _until_tags(ssm, name, want):
    """Poll the parameter's tags until they equal ``want``; return them."""
    seen = {}
    for attempt in range(10):
        seen = _tag_map(ssm, name)
        if seen == want:
            return seen
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"tags never became {want!r}; last read {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """RemoveTagsFromResource refuses a whole TagKeys list holding a 129-character key, removing
    none of its keys, and then removes a 128-character key when it is asked alone.
    """
    assert (len(_LONGEST), len(_TOO_LONG)) == (128, 129)
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-rtlen-") + "/tagged"

    ssm.put_parameter(
        Name=name, Value="v", Type="String",
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _LONGEST, "Value": "long"}],
    )
    ctx.on_cleanup(_drop(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    full = {"sim2real": CHECK, _LONGEST: "long"}
    _until_tags(ssm, name, full)

    code, message = _refusal(
        lambda: ssm.remove_tags_from_resource(
            ResourceType="Parameter", ResourceId=name, TagKeys=[_LONGEST, _TOO_LONG]
        )
    )
    assert code == "ValidationException", f"a 129-character tag key was refused with {code!r}"
    assert message == (
        "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: Member "
        "must satisfy constraint: [Member must have length less than or equal to 128, Member "
        "must have length greater than or equal to 1, Member must satisfy regular expression "
        "pattern: ^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$]"
    ), f"a 129-character tag key was refused with message {message!r}"

    kept = _tag_map(ssm, name)
    assert kept == full, f"the refused removal still changed the tags to {kept!r}"

    ssm.remove_tags_from_resource(ResourceType="Parameter", ResourceId=name, TagKeys=[_LONGEST])
    left = _until_tags(ssm, name, {"sim2real": CHECK})
    assert _LONGEST not in left, f"the 128-character key survived its removal: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
