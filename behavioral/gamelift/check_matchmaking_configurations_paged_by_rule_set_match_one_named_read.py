"""matchmaking-configurations-paged-by-rule-set-match-one-named-read."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "matchmaking-configurations-paged-by-rule-set-match-one-named-read"
GROUP = "pagination"
SERVICES = ["gamelift"]

_COUNT = 3
_PAGE_SIZE = 1


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_rule_set(gl, name: str) -> None:
    """Delete the rule set, waiting out the configurations whose deletion still holds it."""
    for attempt in range(6):
        try:
            gl.delete_matchmaking_rule_set(Name=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "InvalidRequestException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)


def _rule_set_body(name: str) -> str:
    return json.dumps({
        "name": name,
        "ruleLanguageVersion": "1.0",
        "teams": [{"name": "duelists", "minPlayers": 1, "maxPlayers": 2}],
    })


def _pages_by_rule_set(gl, rule_set: str) -> list[list[str]]:
    """Every page of configurations using ``rule_set``, at one configuration per page."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {"RuleSetName": rule_set, "Limit": _PAGE_SIZE}
        if token:
            kwargs["NextToken"] = token
        out = gl.describe_matchmaking_configurations(**kwargs)
        pages.append([c["Name"] for c in out["Configurations"]])
        token = out.get("NextToken")
        if not token:
            return pages
        # A token per configuration plus one closing page bounds a correct listing.
        assert len(pages) <= _COUNT + 1, f"still paging after {len(pages)} pages: {pages!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging the configurations that use one rule set a configuration at a time returns each
    of them exactly once, the same set a single read by name returns, with no page over the limit.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_DescribeMatchmakingConfigurations.html
    """
    gl = ctx.client("gamelift")
    rule_set = ctx.unique_name("sim2real-mmpage-rs-")
    gl.create_matchmaking_rule_set(
        Name=rule_set, RuleSetBody=_rule_set_body(rule_set),
        Tags=[{"Key": "sim2real", "Value": rule_set}],
    )
    ctx.on_cleanup(lambda: _drop_rule_set(gl, rule_set))

    names = []
    for i in range(_COUNT):
        name = ctx.unique_name(f"sim2real-mmpage-{i}-")
        gl.create_matchmaking_configuration(
            Name=name, RuleSetName=rule_set, RequestTimeoutSeconds=60,
            AcceptanceRequired=False, FlexMatchMode="STANDALONE",
            Tags=[{"Key": "sim2real", "Value": name}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: gl.delete_matchmaking_configuration(Name=n),
                                 "NotFoundException"))
        names.append(name)

    deadline = time.monotonic() + 60.0
    while True:  # a configuration just created may take a moment to read back
        named = gl.describe_matchmaking_configurations(Names=names)
        one_read = [c["Name"] for c in named["Configurations"]]
        if sorted(one_read) == sorted(names) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(one_read) == sorted(names), (
        f"a read naming the {len(names)} configurations returned {one_read!r}"
    )
    assert "NextToken" not in named, f"a read of {len(names)} names returned a NextToken"
    by_rule_set = {c["Name"]: c["RuleSetName"] for c in named["Configurations"]}
    assert set(by_rule_set.values()) == {rule_set}, f"configurations name rule sets {by_rule_set!r}"

    # A configuration just created may take a moment to appear under its rule set.
    deadline = time.monotonic() + 60.0
    while True:
        pages = _pages_by_rule_set(gl, rule_set)
        flat = [n for page in pages for n in page]
        if sorted(set(flat)) == sorted(names) or time.monotonic() > deadline:
            break
        time.sleep(2)
    oversized = [p for p in pages if len(p) > _PAGE_SIZE]
    assert not oversized, f"pages over Limit={_PAGE_SIZE}: {oversized!r}"
    assert len(flat) == len(set(flat)), f"a configuration was paged twice: {flat!r}"
    assert sorted(flat) == sorted(one_read), (
        f"paging by rule set gave {sorted(flat)!r}, the named read {sorted(one_read)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
