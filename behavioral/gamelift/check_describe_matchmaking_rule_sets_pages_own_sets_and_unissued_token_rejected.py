"""describe-matchmaking-rule-sets-pages-own-sets-and-unissued-token-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-matchmaking-rule-sets-pages-own-sets-and-unissued-token-rejected"
GROUP = "matchmaking"
SERVICES = ["gamelift"]


def _body(team: str) -> str:
    return json.dumps({
        "ruleLanguageVersion": "1.0",
        "teams": [{"name": team, "minPlayers": 1, "maxPlayers": 2}],
    })


def _teardown(undo, *gone_codes: str):
    """A delete wrapper that tolerates only the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _pages(gl, limit: int, budget_s: float) -> list[list[str]]:
    """Rule-set names page by page at ``limit`` per page, until no NextToken comes back."""
    deadline = time.monotonic() + budget_s
    out: list[list[str]] = []
    token = None
    while True:
        args = {"Limit": limit}
        if token:
            args["NextToken"] = token
        page = gl.describe_matchmaking_rule_sets(**args)
        out.append([r["RuleSetName"] for r in page["RuleSets"]])
        token = page.get("NextToken")
        if not token:
            return out
        if time.monotonic() > deadline:
            raise AssertionError(f"paging did not end within {budget_s:.0f}s ({len(out)} pages)")


def _unpaged(gl, budget_s: float) -> list[str]:
    deadline = time.monotonic() + budget_s
    names: list[str] = []
    token = None
    while True:
        page = gl.describe_matchmaking_rule_sets(**({"NextToken": token} if token else {}))
        names.extend(r["RuleSetName"] for r in page["RuleSets"])
        token = page.get("NextToken")
        if not token:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the default-size walk did not end within {budget_s:.0f}s")


def _named(gl, names: list[str], budget_s: float) -> list[dict]:
    """A Names read, retried while a just-created rule set is still answered as not found."""
    deadline = time.monotonic() + budget_s
    for _ in range(10):
        try:
            return gl.describe_matchmaking_rule_sets(Names=names)["RuleSets"]
        except ClientError as exc:
            message = exc.response["Error"].get("Message", "")
            if not message.startswith("Failed to find rule set") or time.monotonic() > deadline:
                raise
        time.sleep(2)
    raise AssertionError(f"the rule sets {names!r} were never all found by name")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) ``fn`` is refused with; it raises AssertionError if the call succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeMatchmakingRuleSets paged two at a time yields each own rule set once, as the unpaged walk
    does; a NextToken it never issued, a Limit beside Names and a Limit above 10 are each refused
    with InvalidRequestException.
    """
    gl = ctx.client("gamelift")
    left = ctx.time_left()
    left = 300.0 if left is None else left
    budget = max(20.0, min(120.0, left / 4))
    marker = [{"Key": "sim2real", "Value": CHECK}]

    mine = []
    for team in ("red", "blue", "gold"):
        name = ctx.unique_name(f"sim2real-rspage-{team}-")
        arn = gl.create_matchmaking_rule_set(Name=name, RuleSetBody=_body(team), Tags=marker)[
            "RuleSet"]["RuleSetArn"]
        ctx.on_cleanup(
            _teardown(lambda n=name: gl.delete_matchmaking_rule_set(Name=n), "NotFoundException")
        )
        assert re.fullmatch(rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}:{ctx.account}:matchmakingruleset/{re.escape(name)}", arn), (
            f"rule set ARN shape: {arn!r}"
        )
        mine.append(name)
    own = set(mine)

    named = _named(gl, mine, budget)
    bodies = {r["RuleSetName"]: json.loads(r["RuleSetBody"])["teams"][0]["name"] for r in named}
    assert bodies == dict(zip(mine, ("red", "blue", "gold"))), f"named read returned {bodies!r}"

    deadline = time.monotonic() + budget
    while True:
        pages = _pages(gl, 2, budget)
        flat = [n for p in pages for n in p]
        if own <= set(flat):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the paged walk never reached {sorted(own - set(flat))!r}")
        time.sleep(2)
    oversized = [p for p in pages if len(p) > 2]
    assert oversized == [], f"pages larger than Limit=2: {oversized!r}"
    repeated = sorted({n for n in flat if flat.count(n) > 1})
    assert repeated == [], f"rule sets returned on more than one page: {repeated!r}"
    assert len(pages) >= 2, f"three own rule sets came back in {len(pages)} page of Limit=2"
    deadline = time.monotonic() + budget
    while True:
        whole = _unpaged(gl, budget)
        if own <= set(whole) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert {n for n in whole if n in own} == own, f"the unpaged walk lacks {sorted(own - set(whole))!r}"

    first = gl.describe_matchmaking_rule_sets(Limit=1)
    issued = first.get("NextToken")
    assert isinstance(issued, str) and issued, f"Limit=1 over three rule sets issued no NextToken: {first!r}"
    follow = gl.describe_matchmaking_rule_sets(Limit=1, NextToken=issued)["RuleSets"]
    assert len(follow) == 1 and follow[0]["RuleSetName"] != first["RuleSets"][0]["RuleSetName"], (
        f"the issued token did not lead to the next rule set: {follow!r}"
    )

    refused = {
        "unissued token": _refusal(
            lambda: gl.describe_matchmaking_rule_sets(Limit=1, NextToken="sim2real-never-issued")
        ),
        "Limit with Names": _refusal(lambda: gl.describe_matchmaking_rule_sets(Names=mine, Limit=1)),
        "Limit 11": _refusal(lambda: gl.describe_matchmaking_rule_sets(Limit=11)),
    }
    expected = {
        "unissued token": ("InvalidRequestException", "Invalid NextToken"),
        "Limit with Names": (
            "InvalidRequestException",
            "Can't specify limit or nextToken when specifying ruleSetNames",
        ),
        "Limit 11": (
            "InvalidRequestException",
            "1 validation error detected: Value at 'limit' failed to satisfy constraint: "
            "Member must have value less than or equal to 10",
        ),
    }
    assert refused == expected, f"refusals were {refused!r}, expected {expected!r}"

    capped = gl.describe_matchmaking_rule_sets(Limit=10)
    at_cap = [r["RuleSetName"] for r in capped["RuleSets"]]
    assert 0 < len(at_cap) <= 10, f"Limit=10 returned {len(at_cap)} rule sets"
    if not capped.get("NextToken"):
        # A last page holds every rule set, so the check's own sets are on it.
        assert own <= set(at_cap), f"the single Limit=10 page lacks {sorted(own - set(at_cap))!r}"
    again = _named(gl, mine, budget)
    assert {r["RuleSetName"] for r in again} == own, (
        f"the same Names read without Limit returned {sorted(r['RuleSetName'] for r in again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
