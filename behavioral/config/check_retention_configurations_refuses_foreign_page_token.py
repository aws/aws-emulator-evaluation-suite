"""retention-configurations-refuses-foreign-page-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retention-configurations-refuses-foreign-page-token"
GROUP = "pagination"
SERVICES = ["config"]


def _expect_error(op, **params):
    """Call ``op`` expecting a refusal; returns (code, message) and raises if it succeeds."""
    try:
        reply = op(**params)
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code"), e.get("Message")
    reply.pop("ResponseMetadata", None)
    raise AssertionError(f"{op.__name__} accepted {params!r} and returned {reply!r}")


def _remove(cfg, query: str):
    def go() -> None:
        try:
            cfg.delete_stored_query(QueryName=query)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _visible(cfg, names: set) -> bool:
    """True once a full walk of ListStoredQueries includes every name in ``names``."""
    found: set = set()
    req: dict = {"MaxResults": 100}
    while True:
        page = cfg.list_stored_queries(**req)
        found.update(m["QueryName"] for m in page["StoredQueryMetadata"])
        if names <= found:
            return True
        if not page.get("NextToken"):
            return False
        req["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeRetentionConfigurations honours only tokens it issued: a live ListStoredQueries
    NextToken is refused as InvalidNextTokenException, though that token still resumes its own listing.
    """
    cfg = ctx.client("config")
    mine = set()
    for tag in ("x", "y"):
        query = ctx.unique_name(f"sim2real-rcp-{tag}-")
        cfg.put_stored_query(
            StoredQuery={
                "QueryName": query,
                "Description": "sim2real token issuer",
                "Expression": "SELECT accountId WHERE resourceType = 'AWS::IAM::Role'",
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_remove(cfg, query))
        mine.add(query)

    shown = False
    for _ in range(10):
        shown = _visible(cfg, mine)
        if shown:
            break
        time.sleep(2)
    assert shown, (
        f"the saved stored queries {sorted(mine)!r} never appeared in ListStoredQueries"
    )

    lead = cfg.list_stored_queries(MaxResults=1)
    token = lead.get("NextToken")
    assert token, "ListStoredQueries with MaxResults=1 over two saved queries issued no NextToken"
    lead_name = lead["StoredQueryMetadata"][0]["QueryName"]

    plain = cfg.describe_retention_configurations()
    assert "RetentionConfigurations" in plain, (
        f"DescribeRetentionConfigurations without a token returned keys {sorted(plain)!r}"
    )

    got = _expect_error(cfg.describe_retention_configurations, NextToken=token)
    assert got == ("InvalidNextTokenException", "The nextToken provided is invalid"), (
        f"DescribeRetentionConfigurations with a ListStoredQueries token answered {got!r}"
    )

    follow = cfg.list_stored_queries(MaxResults=1, NextToken=token)["StoredQueryMetadata"]
    assert len(follow) == 1 and follow[0]["QueryName"] != lead_name, (
        f"after the refusal the token should resume past {lead_name!r}, got {follow!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
