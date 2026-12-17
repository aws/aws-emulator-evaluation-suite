"""tag-resource-key-with-unlisted-character-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-key-with-unlisted-character-rejected"
GROUP = "tags"
SERVICES = ["xray"]

#: Every character class the tag rules list: letters, digits, space and _ . : / = + - @.
_LISTED_KEY = "Cost Ctr_9.a:b/c=d+e-f@g"
_LISTED_VALUE = "Team 7_x.y:z/w=v+u-t@s"
#: The same key with one character the rules do not list.
_UNLISTED_KEY = "Cost Ctr_9.a:b/c=d+e-f#g"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _tag_map(xr, arn: str) -> dict[str, str]:
    found: dict[str, str] = {}
    kwargs = {"ResourceARN": arn}
    while True:
        page = xr.list_tags_for_resource(**kwargs)
        found.update({t["Key"]: t["Value"] for t in page["Tags"]})
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """TagResource stores a key and value built from every listed character class, and refuses
    the same key with one unlisted character, leaving the group's tags unchanged.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xr-")
    created = xr.create_group(
        GroupName=name,
        FilterExpression='service("tag-charset")',
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=name: xr.delete_group(GroupName=n))
    arn = created["Group"]["GroupARN"]
    assert re.fullmatch(
        rf"arn:[^:]+:xray:{re.escape(ctx.region)}:{ctx.account}:group/{re.escape(name)}/[A-Z2-7]+",
        arn,
    ), (
        f"GroupARN {arn!r} is not a group ARN of this account and region naming {name!r}"
    )

    xr.tag_resource(ResourceARN=arn, Tags=[{"Key": _LISTED_KEY, "Value": _LISTED_VALUE}])
    after_control = _tag_map(xr, arn)
    assert after_control == {"sim2real": CHECK, _LISTED_KEY: _LISTED_VALUE}, (
        f"after tagging with the listed characters the group holds {after_control!r}"
    )

    got = _refusal(
        lambda: xr.tag_resource(ResourceARN=arn, Tags=[{"Key": _UNLISTED_KEY, "Value": "x"}])
    )
    assert got == (
        "InvalidRequestException",
        "Tags can only contain letters, numbers, spaces, and the following special characters: "
        "_ . : / = + - @",
    ), (
        f"a tag key holding '#' was refused with {got!r}"
    )

    after_refusal = _tag_map(xr, arn)
    assert after_refusal == after_control, (
        f"the refused TagResource changed the group's tags from {after_control!r} to "
        f"{after_refusal!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
