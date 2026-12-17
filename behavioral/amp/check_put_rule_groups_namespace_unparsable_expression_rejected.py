"""put-rule-groups-namespace-unparsable-expression-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-groups-namespace-unparsable-expression-rejected"
GROUP = "rule-groups"
SERVICES = ["amp"]

_GROUP_NAME = "svc-recording"
_RECORD = "svc:up:count"
_EXPR_LINE_PREFIX = "        expr: "


def _rules(expr: str) -> bytes:
    """A one-group, one-rule rules file whose recording rule evaluates ``expr``."""
    return (
        "groups:\n"
        f"  - name: {_GROUP_NAME}\n"
        "    rules:\n"
        f"      - record: {_RECORD}\n"
        f"{_EXPR_LINE_PREFIX}{expr}\n"
    ).encode()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call):
    """(code, message) of the error ``call()`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)``; raise with the last value when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _remove_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace, then wait until DescribeWorkspace no longer finds it."""
    amp.delete_workspace(workspaceId=workspace_id)
    deadline = time.monotonic() + 300
    while True:
        try:
            amp.describe_workspace(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("workspace still listed 300s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRuleGroupsNamespace refuses a rules file whose PromQL does not parse with a
    ValidationException naming the rule, and the namespace keeps serving its previous rules.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/AMP-rules-edit.html
    """
    amp = ctx.client("amp")

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-rgbad-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_workspace(amp, w),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"ws-[0-9a-f-]+", workspace_id), f"unexpected workspace id {workspace_id!r}"
    _until(lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
           lambda s: s == "ACTIVE", "workspace ACTIVE", 300)

    name = ctx.unique_name("sim2real-rgbad-")
    amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_rules("count(up)"), tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(
        lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=name),
        "ResourceNotFoundException"))

    def describe():
        ns = amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name)["ruleGroupsNamespace"]
        if ns["status"]["statusCode"].endswith("_FAILED"):
            raise AssertionError(f"namespace reached {ns['status']!r}")
        return ns

    _until(describe, lambda ns: ns["status"]["statusCode"] == "ACTIVE", "namespace ACTIVE", 240)

    good = _rules("count(up) by (job)")
    amp.put_rule_groups_namespace(workspaceId=workspace_id, name=name, data=good)
    serving = _until(describe, lambda ns: ns["status"]["statusCode"] == "ACTIVE" and ns["data"] == good,
                     "valid update ACTIVE", 240)

    broken_expr = "count(up"
    got = _refused(lambda: amp.put_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_rules(broken_expr)))
    # Positions are 1-based: the rules file's line and column of the expression, then the
    # column inside the expression where the parser ran out of input.
    expected = (
        "ValidationException",
        f'Invalid RuleGroupsNamespace data: [5:{len(_EXPR_LINE_PREFIX) + 1}: group "{_GROUP_NAME}", '
        f'rule 1, "{_RECORD}": could not parse expression: 1:{len(broken_expr) + 1}: '
        "parse error: unclosed left parenthesis]",
    )
    assert got == expected, f"the unparsable rules file was answered {got!r}, expected {expected!r}"

    held = describe()
    assert held["status"]["statusCode"] == "ACTIVE", f"the refused put left status {held['status']!r}"
    assert held["data"] == good, f"the refused put changed the rules to {held['data']!r}"
    assert held["modifiedAt"] == serving["modifiedAt"], (
        f"the refused put moved modifiedAt from {serving['modifiedAt']!r} to {held['modifiedAt']!r}"
    )

    fixed = _rules("count(up) by (instance)")
    amp.put_rule_groups_namespace(workspaceId=workspace_id, name=name, data=fixed)
    _until(describe, lambda ns: ns["status"]["statusCode"] == "ACTIVE" and ns["data"] == fixed,
           "corrected rules file ACTIVE", 240)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
