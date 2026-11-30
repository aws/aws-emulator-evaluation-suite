"""remove-tags-key-outside-tag-charset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remove-tags-key-outside-tag-charset-rejected"
GROUP = "tagging"
SERVICES = ["ssm"]

_KEY_PATTERN = r"^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _tag_map(ssm, name: str) -> dict[str, str]:
    listed = ssm.list_tags_for_resource(ResourceType="Parameter", ResourceId=name)["TagList"]
    return {t["Key"]: t["Value"] for t in listed}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RemoveTagsFromResource naming a key with a character outside the tag-key pattern is refused
    as a whole: the valid key beside it stays; with a legal neighbour key the removal goes through.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-untagkey-") + "/setting"
    start = {"sim2real": CHECK, "team": "data", "tier": "gold"}

    ssm.put_parameter(
        Name=name,
        Value="initial",
        Type="String",
        Tags=[{"Key": k, "Value": v} for k, v in start.items()],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    bad_key = "team!lead"
    got = _refusal(
        lambda: ssm.remove_tags_from_resource(
            ResourceType="Parameter", ResourceId=name, TagKeys=["team", bad_key]
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'tagKeys' failed to satisfy constraint: "
        "Member must satisfy constraint: [Member must have length less than or equal to 128, "
        "Member must have length greater than or equal to 1, "
        f"Member must satisfy regular expression pattern: {_KEY_PATTERN}]",
    )
    assert got == expected, f"a '!' in a tag key to remove gave {got!r}, expected {expected!r}"

    after_refusal = _tag_map(ssm, name)
    assert after_refusal == start, (
        f"the refused removal changed the tags from {start!r} to {after_refusal!r}"
    )

    ssm.remove_tags_from_resource(
        ResourceType="Parameter", ResourceId=name, TagKeys=["team", "team-lead"]
    )
    after_control = _tag_map(ssm, name)
    assert after_control == {"sim2real": CHECK, "tier": "gold"}, (
        f"removing team plus an absent legal key left tags {after_control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
