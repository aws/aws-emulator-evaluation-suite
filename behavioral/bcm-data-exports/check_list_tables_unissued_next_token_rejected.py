"""list-tables-unissued-next-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-tables-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]

# Base64 of b"unissued": shaped like a page token, never handed out by the service.
_FOREIGN_TOKEN = "dW5pc3N1ZWQ="


def _refusal(call):
    """(code, message, HTTP status) of the ClientError ``call`` raises; success is a failure."""
    try:
        answer = call()
    except ClientError as err:
        return (
            err.response["Error"]["Code"],
            err.response["Error"].get("Message", ""),
            err.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"ListTables accepted a token it never issued and answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTables refuses a NextToken it never issued with a 400 ValidationException, while the
    token it did issue keeps returning the same next page before and after the refusal.
    """
    bdx = ctx.client("bcm-data-exports")

    first = bdx.list_tables(MaxResults=1)
    assert len(first["Tables"]) == 1, f"MaxResults=1 returned {len(first['Tables'])} tables"
    issued = first.get("NextToken")
    assert issued, f"a one-table first page carried no NextToken; keys were {sorted(first)!r}"
    head = first["Tables"][0]["TableName"]

    second = bdx.list_tables(MaxResults=1, NextToken=issued)
    assert len(second["Tables"]) == 1, f"the issued token's page held {len(second['Tables'])} tables"
    follower = second["Tables"][0]["TableName"]
    assert follower != head, f"the issued token repeated the first page's table {head!r}"

    got = _refusal(lambda: bdx.list_tables(MaxResults=1, NextToken=_FOREIGN_TOKEN))
    assert got == ("ValidationException", "", 400), (
        f"an unissued NextToken gave {got!r}, expected ('ValidationException', '', 400)"
    )

    again = bdx.list_tables(MaxResults=1, NextToken=issued)
    names = [t["TableName"] for t in again["Tables"]]
    assert names == [follower], (
        f"after the refusal the issued token returned {names!r}, expected [{follower!r}]"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
