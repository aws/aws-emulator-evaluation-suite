"""organization-config-rules-refuses-foreign-page-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "organization-config-rules-refuses-foreign-page-token"
GROUP = "pagination"
SERVICES = ["config"]

_TOKEN_MESSAGE = "The nextToken provided is invalid"


def _refusal(call):
    """Code and message of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected the request to be refused, it returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _save_query(ctx, cfg, label: str) -> str:
    name = ctx.unique_name(f"sim2real-ocr-{label}-")
    cfg.put_stored_query(
        StoredQuery={
            "QueryName": name,
            "Description": "sim2real page token source",
            "Expression": "SELECT resourceId WHERE resourceType = 'AWS::SQS::Queue'",
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda n=name: cfg.delete_stored_query(QueryName=n), "ResourceNotFoundException")
    )
    return name


def _walk_until(cfg, want: set, attempts: int = 10) -> set:
    """Page through ListStoredQueries until every name in ``want`` has been listed."""
    seen: set = set()
    for _ in range(attempts):
        seen = set()
        kwargs: dict = {"MaxResults": 100}
        while True:
            page = cfg.list_stored_queries(**kwargs)
            seen |= {q["QueryName"] for q in page["StoredQueryMetadata"]}
            if want <= seen or not page.get("NextToken"):
                break
            kwargs["NextToken"] = page["NextToken"]
        if want <= seen:
            return seen
        time.sleep(2)
    return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeOrganizationConfigRules refuses a page token that ListStoredQueries issued, while that
    token still pages ListStoredQueries and an unpaged organization rule listing succeeds.
    """
    cfg = ctx.client("config")
    own = {_save_query(ctx, cfg, "a"), _save_query(ctx, cfg, "b")}

    seen = _walk_until(cfg, own)
    assert own <= seen, f"paging ListStoredQueries never listed {sorted(own - seen)!r}"

    first = cfg.list_stored_queries(MaxResults=1)
    foreign = first["NextToken"]
    first_name = first["StoredQueryMetadata"][0]["QueryName"]
    listed = cfg.describe_organization_config_rules(Limit=1)
    assert isinstance(listed.get("OrganizationConfigRules"), list), (
        f"an unpaged DescribeOrganizationConfigRules returned no rule list: {listed!r}"
    )

    got = _refusal(lambda: cfg.describe_organization_config_rules(Limit=1, NextToken=foreign))
    assert got == ("InvalidNextTokenException", _TOKEN_MESSAGE), (
        f"a ListStoredQueries token handed to DescribeOrganizationConfigRules gave {got!r}"
    )

    resumed = cfg.list_stored_queries(MaxResults=1, NextToken=foreign)["StoredQueryMetadata"]
    assert len(resumed) == 1 and resumed[0]["QueryName"] != first_name, (
        f"after the refusal the token should open the page after {first_name!r}, got {resumed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
