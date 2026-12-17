"""list-asset-types-malformed-next-token-rejected."""
from __future__ import annotations

import base64

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-asset-types-malformed-next-token-rejected"
GROUP = "business-context"
SERVICES = ["glue"]


def _code_and_message(call):
    """The refusal ``call`` draws as ``(code, message)``; an accepted call fails here."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the token was accepted, listing {len(answer.get('Items', []))} item(s)")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAssetTypes continues from the NextToken it issued and refuses a token it never issued,
    plain or base64-shaped, as malformed rather than restarting the listing.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListAssetTypes.html
    """
    glue = ctx.client("glue")

    head = glue.list_asset_types(MaxResults=1)
    issued = head.get("NextToken")
    assert issued, "a one-item segment of the built-in asset types carried no NextToken"
    first_id = head["Items"][0]["Id"]

    resumed = glue.list_asset_types(MaxResults=1, NextToken=issued)
    assert len(resumed["Items"]) == 1, f"the issued token resumed to {len(resumed['Items'])} items"
    assert resumed["Items"][0]["Id"] != first_id, (
        f"the issued token restarted the listing at {first_id!r} instead of continuing"
    )

    forged = base64.b64encode(b"sim2real-not-an-issued-cursor").decode()
    for bad in ("not-a-continuation-token", forged):
        got = _code_and_message(lambda bad=bad: glue.list_asset_types(MaxResults=1, NextToken=bad))
        assert got == ("InvalidInputException", "The token is malformed"), (
            f"NextToken of {len(bad)} chars drew {got!r}"
        )

    again = glue.list_asset_types(MaxResults=1, NextToken=issued)
    assert again["Items"] and again["Items"][0]["Id"] == resumed["Items"][0]["Id"], (
        f"re-reading the issued token after the refusals gave {again['Items']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
