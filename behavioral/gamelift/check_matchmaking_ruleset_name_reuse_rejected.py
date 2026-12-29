"""matchmaking-ruleset-name-reuse-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "matchmaking-ruleset-name-reuse-rejected"
GROUP = "uniqueness"
SERVICES = ["gamelift"]

_FIRST = {
    "name": "duel_by_skill",
    "ruleLanguageVersion": "1.0",
    "playerAttributes": [{"name": "skill", "type": "number", "default": 10}],
    "teams": [
        {"name": "red", "minPlayers": 1, "maxPlayers": 2},
        {"name": "blue", "minPlayers": 1, "maxPlayers": 2},
    ],
    "rules": [
        {
            "name": "close_skill",
            "type": "distance",
            "measurements": ["avg(teams[*].players.attributes[skill])"],
            "referenceValue": "avg(flatten(teams[*].players.attributes[skill]))",
            "maxDistance": 20,
        }
    ],
    "expansions": [
        {
            "target": "rules[close_skill].maxDistance",
            "steps": [{"waitTimeSeconds": 15, "value": 40}],
        }
    ],
}

_SECOND = {
    "name": "solo_queue",
    "ruleLanguageVersion": "1.0",
    "teams": [{"name": "everyone", "minPlayers": 2, "maxPlayers": 4}],
}


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_rule_set(gl, name: str) -> None:
    try:
        gl.delete_matchmaking_rule_set(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _bodies(gl, **ident) -> list[str]:
    return [r["RuleSetBody"] for r in gl.describe_matchmaking_rule_sets(**ident)["RuleSets"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule set name is unique and a rule set is immutable: a second create under a taken name
    is refused with InvalidRequestException, and reads by name and by ARN keep the first body.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/flexmatchguide/match-create-ruleset.html
    """
    gl = ctx.client("gamelift")
    taken = ctx.unique_name("sim2real-rsreuse-")
    fresh = ctx.unique_name("sim2real-rsfresh-")
    first_body = json.dumps(_FIRST)
    second_body = json.dumps(_SECOND)
    tag = [{"Key": "sim2real", "Value": CHECK}]

    created = gl.create_matchmaking_rule_set(Name=taken, RuleSetBody=first_body, Tags=tag)
    ctx.on_cleanup(lambda n=taken: _drop_rule_set(gl, n))
    rule_set = created["RuleSet"]
    arn = rule_set["RuleSetArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:gamelift:{re.escape(ctx.region)}:{ctx.account}:matchmakingruleset/{re.escape(taken)}",
        arn,
    ), f"rule set ARN has an unexpected form: {arn!r}"
    assert rule_set["RuleSetName"] == taken, f"create named the rule set {rule_set['RuleSetName']!r}"

    by_name = _bodies(gl, Names=[taken])
    assert len(by_name) == 1, f"describe by name returned {len(by_name)} rule sets"
    assert json.loads(by_name[0]) == _FIRST, f"describe by name returned body {by_name[0]!r}"
    by_arn = _bodies(gl, Names=[arn])
    assert by_arn == by_name, f"describe by ARN returned {by_arn!r}, by name {by_name!r}"

    # The legal neighbour: the same second body under an unused name is accepted.
    control = gl.create_matchmaking_rule_set(Name=fresh, RuleSetBody=second_body, Tags=tag)
    ctx.on_cleanup(lambda n=fresh: _drop_rule_set(gl, n))
    assert control["RuleSet"]["RuleSetName"] == fresh, (
        f"control create named the rule set {control['RuleSet']['RuleSetName']!r}"
    )
    assert json.loads(control["RuleSet"]["RuleSetBody"]) == _SECOND, (
        f"control create returned body {control['RuleSet']['RuleSetBody']!r}"
    )

    got = _refusal(
        lambda: gl.create_matchmaking_rule_set(Name=taken, RuleSetBody=second_body, Tags=tag)
    )
    assert got == ("InvalidRequestException", (
        f"Rule Set {taken} already exists and cannot be modified after creation. "
        "Please create a new Rule Set with a different name."
    )), (
        f"a create under a taken rule set name answered {got!r}"
    )

    after = _bodies(gl, Names=[taken])
    assert len(after) == 1 and json.loads(after[0]) == _FIRST, (
        f"after the refused create the rule set body reads {after!r}, expected the first body"
    )
    after_by_arn = _bodies(gl, Names=[arn])
    assert after_by_arn == after, (
        f"after the refused create describe by ARN returned {after_by_arn!r}, by name {after!r}"
    )

    gl.delete_matchmaking_rule_set(Name=taken)
    gone = _refusal(lambda: gl.describe_matchmaking_rule_sets(Names=[taken]))
    assert gone == ("InvalidRequestException", f"Failed to find rule set: {taken}"), (
        f"describe of a deleted rule set answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
