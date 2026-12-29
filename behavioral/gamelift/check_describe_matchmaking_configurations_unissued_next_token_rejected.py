"""describe-matchmaking-configurations-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-matchmaking-configurations-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["gamelift"]

_UNISSUED = "sim2real-token-never-issued"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A NextToken the service never issued is refused with InvalidRequestException, while the
    token a real first page returned resumes the same listing to its other configuration.

    Reference: https://docs.aws.amazon.com/gameliftservers/latest/apireference/API_DescribeMatchmakingConfigurations.html
    """
    gl = ctx.client("gamelift")
    rule_set = ctx.unique_name("sim2real-mmtok-rs-")
    gl.create_matchmaking_rule_set(
        Name=rule_set,
        RuleSetBody=json.dumps({
            "name": rule_set, "ruleLanguageVersion": "1.0",
            "teams": [{"name": "pair", "minPlayers": 2, "maxPlayers": 2}],
        }),
        Tags=[{"Key": "sim2real", "Value": rule_set}],
    )
    ctx.on_cleanup(lambda: _drop_rule_set(gl, rule_set))
    names = []
    for label in ("first", "second"):
        name = ctx.unique_name(f"sim2real-mmtok-{label}-")
        gl.create_matchmaking_configuration(
            Name=name, RuleSetName=rule_set, RequestTimeoutSeconds=30,
            AcceptanceRequired=False, FlexMatchMode="STANDALONE",
            Tags=[{"Key": "sim2real", "Value": name}],
        )
        ctx.on_cleanup(_teardown(lambda n=name: gl.delete_matchmaking_configuration(Name=n),
                                 "NotFoundException"))
        names.append(name)

    # Poll until the first one-item page carries a token: both configurations are listed.
    deadline = time.monotonic() + 60.0
    while True:
        first = gl.describe_matchmaking_configurations(RuleSetName=rule_set, Limit=1)
        if first.get("NextToken") or time.monotonic() > deadline:
            break
        time.sleep(2)
    token = first.get("NextToken")
    assert token, f"a one-item page of two configurations carried no NextToken: {first!r}"
    rest = gl.describe_matchmaking_configurations(RuleSetName=rule_set, Limit=1, NextToken=token)
    seen = [c["Name"] for c in first["Configurations"] + rest["Configurations"]]
    assert sorted(seen) == sorted(names), f"the issued token resumed to {seen!r}, wanted {names!r}"

    got = _refusal(lambda: gl.describe_matchmaking_configurations(
        RuleSetName=rule_set, Limit=1, NextToken=_UNISSUED))
    assert got == ("InvalidRequestException", "Invalid NextToken"), (
        f"an unissued NextToken gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
