"""organization-conformance-packs-refuses-foreign-page-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "organization-conformance-packs-refuses-foreign-page-token"
GROUP = "pagination"
SERVICES = ["config"]


def _refused(fn):
    """The (code, message) pair ``fn`` is refused with; an accepted call raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to fail but answered {out!r}")


def _delete_query(cfg, name: str):
    def undo() -> None:
        try:
            cfg.delete_stored_query(QueryName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _listed_names(cfg, expected: set) -> set:
    """Stored query names across every ListStoredQueries page, re-read until ``expected`` shows."""
    names: set = set()
    for _ in range(10):
        names = set()
        token = None
        while True:
            kw = {"MaxResults": 100, **({"NextToken": token} if token else {})}
            resp = cfg.list_stored_queries(**kw)
            names.update(item["QueryName"] for item in resp["StoredQueryMetadata"])
            token = resp.get("NextToken")
            if not token or expected <= names:
                break
        if expected <= names:
            break
        time.sleep(2)
    return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken minted by ListStoredQueries is not a page of DescribeOrganizationConformancePacks:
    that operation answers InvalidNextTokenException, and the token keeps working where it came from.
    """
    cfg = ctx.client("config")
    created = set()
    for suffix in ("first", "second"):
        qname = ctx.unique_name(f"sim2real-ocp-{suffix}-")
        cfg.put_stored_query(
            StoredQuery={
                "QueryName": qname,
                "Expression": "SELECT resourceType, COUNT(*) GROUP BY resourceType",
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_delete_query(cfg, qname))
        created.add(qname)

    missing = created - _listed_names(cfg, created)
    assert not missing, f"ListStoredQueries never returned the saved queries {sorted(missing)!r}"

    head = cfg.list_stored_queries(MaxResults=1)
    issued = head.get("NextToken")
    assert issued and len(head["StoredQueryMetadata"]) == 1, (
        f"a single-item page over two or more stored queries should carry a NextToken: {head!r}"
    )

    baseline = cfg.describe_organization_conformance_packs(Limit=1)
    assert "OrganizationConformancePacks" in baseline, (
        f"DescribeOrganizationConformancePacks without a token returned {sorted(baseline)!r}"
    )

    answer = _refused(
        lambda: cfg.describe_organization_conformance_packs(Limit=1, NextToken=issued)
    )
    assert answer == ("InvalidNextTokenException", "The nextToken provided is invalid"), (
        f"DescribeOrganizationConformancePacks given another operation's token answered {answer!r}"
    )

    nxt = cfg.list_stored_queries(MaxResults=1, NextToken=issued)["StoredQueryMetadata"]
    assert len(nxt) == 1 and nxt[0]["QueryName"] != head["StoredQueryMetadata"][0]["QueryName"], (
        f"the issued token should still open the next stored query page, got {nxt!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
