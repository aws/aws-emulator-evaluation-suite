"""rule-groups-namespace-deleted-then-describe-not-found."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rule-groups-namespace-deleted-then-describe-not-found"
GROUP = "rule-groups"
SERVICES = ["amp"]

_RULES = (
    b"groups:\n"
    b"  - name: node-health\n"
    b"    rules:\n"
    b"      - record: node:up:sum\n"
    b"        expr: sum(up)\n"
)
_GONE = ("ResourceNotFoundException", "Rule groups namespace not found.")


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


def _refused_within(call, budget_s: float):
    """Retry ``call()`` while it still succeeds, until it is refused; then (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
        except ClientError as exc:
            err = exc.response["Error"]
            return err.get("Code"), err.get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"the call still succeeded {budget_s:.0f}s after the delete")
        time.sleep(2)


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


def _listed_names(amp, workspace_id: str, name: str) -> set:
    pages = amp.get_paginator("list_rule_groups_namespaces").paginate(
        workspaceId=workspace_id, name=name
    )
    return {ns["name"] for page in pages for ns in page["ruleGroupsNamespaces"]}


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted rule groups namespace is refused by Describe, Put and Delete with
    ResourceNotFoundException, leaves the name-filtered list, and its name can be created again.

    Reference: https://docs.aws.amazon.com/prometheus/latest/userguide/AMP-rules-upload.html
    """
    amp = ctx.client("amp")

    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-rgns-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(_teardown(lambda w=workspace_id: _remove_workspace(amp, w),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"ws-[0-9a-f-]+", workspace_id), f"unexpected workspace id {workspace_id!r}"
    _until(lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
           lambda s: s == "ACTIVE", "workspace ACTIVE", 300)

    name = ctx.unique_name("sim2real-rgns-")
    created = amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_RULES, tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(
        lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=name),
        "ResourceNotFoundException"))
    arn_form = (rf"arn:[^:]+:aps:{re.escape(ctx.region)}:{ctx.account}:"
                rf"rulegroupsnamespace/{re.escape(workspace_id)}/{re.escape(name)}")
    assert re.fullmatch(arn_form, created["arn"]), f"namespace arn has an unexpected form: {created['arn']!r}"

    def describe():
        ns = amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name)["ruleGroupsNamespace"]
        if ns["status"]["statusCode"].endswith("_FAILED"):
            raise AssertionError(f"namespace reached {ns['status']!r}")
        return ns

    live = _until(describe, lambda ns: ns["status"]["statusCode"] == "ACTIVE", "namespace ACTIVE", 240)
    assert live["data"] == _RULES, f"namespace holds {live['data']!r}, not the rules file sent"
    listed = _until(lambda: _listed_names(amp, workspace_id, name), lambda names: name in names,
                    "namespace in the name-filtered list", 60)
    assert name in listed, f"name-filtered list returned {sorted(listed)!r}"

    amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=name)
    got = _refused_within(lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name), 180)
    assert got == _GONE, f"DescribeRuleGroupsNamespace after the delete answered {got!r}, expected {_GONE!r}"

    got = _refused(lambda: amp.put_rule_groups_namespace(workspaceId=workspace_id, name=name, data=_RULES))
    assert got == _GONE, f"PutRuleGroupsNamespace on the deleted namespace answered {got!r}, expected {_GONE!r}"
    got = _refused(lambda: amp.delete_rule_groups_namespace(workspaceId=workspace_id, name=name))
    assert got == _GONE, f"a second DeleteRuleGroupsNamespace answered {got!r}, expected {_GONE!r}"

    remaining = _until(lambda: _listed_names(amp, workspace_id, name), lambda names: name not in names,
                       "namespace gone from the name-filtered list", 60)
    assert name not in remaining, f"deleted namespace still listed: {sorted(remaining)!r}"

    amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_RULES, tags={"sim2real": CHECK}
    )
    again = _until(describe, lambda ns: ns["status"]["statusCode"] == "ACTIVE", "recreated namespace ACTIVE", 240)
    assert again["data"] == _RULES, f"recreated namespace holds {again['data']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
