"""create-group-tag-key-invalid-character-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-tag-key-invalid-character-rejected"
GROUP = "tag-validation"
SERVICES = ["xray"]

# Every punctuation character the tag rules allow, plus a space.
_ALLOWED_KEY = "a-z A-Z 0-9 _.:/=+-@"
_REFUSED_KEY = "cost#centre"
_CHARSET_MESSAGE = (
    "Tags can only contain letters, numbers, spaces, and the following special characters: "
    "_ . : / = + - @"
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_group(xray, name: str) -> None:
    try:
        xray.delete_group(GroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidRequestException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateGroup accepts a tag key made of every allowed punctuation character and stores it
    verbatim, and refuses a key holding '#' with its exact error, creating no group.

    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-tagging.html
    """
    xray = ctx.client("xray")
    good = ctx.unique_name("sim2real-tkok-")
    bad = ctx.unique_name("sim2real-tkbad-")

    created = xray.create_group(
        GroupName=good,
        FilterExpression=f'service("{good}")',
        Tags=[{"Key": _ALLOWED_KEY, "Value": "x_.:/=+-@ y"}],
    )
    ctx.on_cleanup(lambda n=good: _delete_group(xray, n))
    listed = xray.list_tags_for_resource(ResourceARN=created["Group"]["GroupARN"])["Tags"]
    assert listed == [{"Key": _ALLOWED_KEY, "Value": "x_.:/=+-@ y"}], (
        f"the group created with an all-allowed-characters tag lists {listed!r}"
    )

    ctx.on_cleanup(lambda n=bad: _delete_group(xray, n))
    code, message = _refusal(
        lambda: xray.create_group(
            GroupName=bad,
            FilterExpression=f'service("{bad}")',
            Tags=[{"Key": _REFUSED_KEY, "Value": "x"}],
        )
    )
    assert (code, message) == ("InvalidRequestException", _CHARSET_MESSAGE), (
        f"a tag key holding '#' gave {(code, message)!r}"
    )

    gone = _refusal(lambda: xray.get_group(GroupName=bad))
    assert gone == ("InvalidRequestException", "Group not found"), (
        f"GetGroup on the refused group's name gave {gone!r}; the refused create must store nothing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
