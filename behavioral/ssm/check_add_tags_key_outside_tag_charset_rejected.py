"""add-tags-key-outside-tag-charset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-tags-key-outside-tag-charset-rejected"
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
    """A tag key with a character outside letters, spaces, digits and _.:/=+-@ fails the whole
    AddTagsToResource request, its valid sibling included; the same tags with a legal key land.
    """
    ssm = ctx.client("ssm")
    name = "/" + ctx.unique_name("sim2real-tagkey-") + "/setting"

    ssm.put_parameter(
        Name=name, Value="initial", Type="String", Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    bad_key = "cost#centre"
    got = _refusal(
        lambda: ssm.add_tags_to_resource(
            ResourceType="Parameter",
            ResourceId=name,
            Tags=[{"Key": "owner", "Value": "platform"}, {"Key": bad_key, "Value": "a1"}],
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'tags.2.member.key' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_KEY_PATTERN}",
    )
    assert got == expected, f"a '#' in a tag key was refused with {got!r}, expected {expected!r}"

    after_refusal = _tag_map(ssm, name)
    assert after_refusal == {"sim2real": CHECK}, (
        f"the refused request changed the parameter's tags to {after_refusal!r}"
    )

    legal = {"owner": "platform", "cost-centre": "a1", "Kostenstelle Zürich": "b2"}
    ssm.add_tags_to_resource(
        ResourceType="Parameter",
        ResourceId=name,
        Tags=[{"Key": k, "Value": v} for k, v in legal.items()],
    )
    after_control = _tag_map(ssm, name)
    assert after_control == {"sim2real": CHECK, **legal}, (
        f"legal keys (a hyphen, a non-ASCII letter, a space) left tags {after_control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
