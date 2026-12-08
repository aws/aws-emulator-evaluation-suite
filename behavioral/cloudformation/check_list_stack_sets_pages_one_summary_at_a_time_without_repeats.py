"""list-stack-sets-pages-one-summary-at-a-time-without-repeats."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stack-sets-pages-one-summary-at-a-time-without-repeats"
GROUP = "stack-sets"
SERVICES = ["cloudformation"]

_BODY = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})
_SINGLE_PAGES = 10
_DRAIN_PAGES = 20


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


def _walk(cfn, own: set[str]) -> tuple[list[dict], list[dict]]:
    """The ACTIVE listing at one summary per page until every own name is seen, then the rest
    at 100 per page, so other stack sets in the account cost a bounded number of calls."""
    single: list[dict] = []
    found: set[str] = set()
    token = None
    while True:
        kwargs = {"Status": "ACTIVE", "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = cfn.list_stack_sets(**kwargs)
        single.append(page)
        found |= {s["StackSetName"] for s in page["Summaries"]} & own
        token = page.get("NextToken")
        if not token or found == own or len(single) >= _SINGLE_PAGES:
            break
    rest: list[dict] = []
    while token:
        if len(rest) >= _DRAIN_PAGES:
            raise AssertionError(f"the listing still carried a NextToken after {_DRAIN_PAGES} pages of 100")
        page = cfn.list_stack_sets(Status="ACTIVE", MaxResults=100, NextToken=token)
        rest.append(page)
        token = page.get("NextToken")
    return single, rest


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListStackSets with MaxResults 1 returns one summary per page and a token to the next,
    and walking the tokens reaches each of two new stack sets exactly once and then ends.
    """
    cfn = ctx.client("cloudformation")
    own: dict[str, str] = {}
    for label in ("a", "b"):
        name = ctx.unique_name(f"sim2real-behav-sslist-{label}-")
        made = cfn.create_stack_set(
            StackSetName=name,
            TemplateBody=_BODY,
            PermissionModel="SELF_MANAGED",
            Description="one summary per page",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: cfn.delete_stack_set(StackSetName=n), "StackSetNotFoundException")
        )
        own[name] = made["StackSetId"]
        assert made["StackSetId"].startswith(f"{name}:"), (
            f"StackSetId {made['StackSetId']!r} does not have the form '<name>:<uuid>'"
        )

    # A listing read right after the creates may lag; walk again until both are present.
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        single, rest = _walk(cfn, set(own))
        pages = single + rest
        seen = [s for p in pages for s in p["Summaries"]]
        if set(own) <= {s["StackSetName"] for s in seen}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after walking {len(pages)} pages, own stack sets missing: "
                f"{sorted(set(own) - {s['StackSetName'] for s in seen})!r}"
            )
        time.sleep(2)

    sizes = [len(p["Summaries"]) for p in single]
    assert all(n <= 1 for n in sizes), f"a page held more than MaxResults=1 summaries: sizes {sizes!r}"
    wide = [len(p["Summaries"]) for p in rest]
    assert all(n <= 100 for n in wide), f"a page held more than MaxResults=100 summaries: sizes {wide!r}"
    assert sizes[0] == 1, f"the first page held {sizes[0]} summaries, expected exactly 1"
    assert pages[0].get("NextToken"), (
        "the first page omitted NextToken although at least two ACTIVE stack sets exist"
    )
    assert all(p.get("NextToken") for p in pages[:-1]), "a page before the last omitted NextToken"
    assert "NextToken" not in pages[-1], f"the last page still carried a NextToken: {pages[-1]!r}"

    ids = [s["StackSetId"] for s in seen]
    repeats = sorted({i for i in ids if ids.count(i) > 1})
    assert not repeats, f"{len(repeats)} stack set id(s) appeared on more than one page"
    for name, stack_set_id in own.items():
        mine = [s for s in seen if s["StackSetName"] == name]
        assert len(mine) == 1, f"stack set {name!r} appeared {len(mine)} times across the pages"
        assert mine[0]["StackSetId"] == stack_set_id, (
            f"the listed StackSetId for {name!r} differs from the one CreateStackSet returned"
        )
        assert mine[0]["Status"] == "ACTIVE", f"{name!r} listed with Status {mine[0]['Status']!r}"
        assert mine[0]["PermissionModel"] == "SELF_MANAGED", (
            f"{name!r} listed with PermissionModel {mine[0].get('PermissionModel')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
