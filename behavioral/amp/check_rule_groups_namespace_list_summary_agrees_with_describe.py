"""rule-groups-namespace-list-summary-agrees-with-describe."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags

CHECK = "rule-groups-namespace-list-summary-agrees-with-describe"
GROUP = "consistency"
SERVICES = ["amp"]

_RULES_FIRST = b"""groups:
  - name: summary-probe
    rules:
      - record: probe:up:sum
        expr: sum(up)
"""

_RULES_SECOND = b"""groups:
  - name: summary-probe
    rules:
      - record: probe:up:count
        expr: count(up)
"""

_FIELDS = ("arn", "createdAt", "modifiedAt", "name", "status", "tags")


def _wait_for(read, done, *, limit_s: float, step_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when ``limit_s`` runs out."""
    stop = time.monotonic() + limit_s
    value = read()
    while not done(value):
        if time.monotonic() > stop:
            raise AssertionError(f"still waiting after {limit_s}s; last read {value!r}")
        time.sleep(step_s)
        value = read()
    return value


def _listed(amp, workspace_id: str, name: str) -> list:
    """Every summary ListRuleGroupsNamespaces returns for ``name``, across all pages."""
    found = []
    token = None
    while True:
        kwargs = {"workspaceId": workspace_id, "name": name, "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = amp.list_rule_groups_namespaces(**kwargs)
        found.extend(s for s in page["ruleGroupsNamespaces"] if s["name"] == name)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A namespace's ListRuleGroupsNamespaces summary carries the same arn, timestamps, name,
    status and tags that DescribeRuleGroupsNamespace returns, after a create and after an update.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-sum-"), tags={"sim2real": "rgn-summary"}
    )["workspaceId"]
    ctx.on_cleanup(lambda ws=workspace_id: amp.delete_workspace(workspaceId=ws))
    assert re.fullmatch(
        r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", workspace_id
    ), f"workspace id is not ws- and a UUID ({len(workspace_id)} chars)"
    _wait_for(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        limit_s=180,
    )

    name = ctx.unique_name("sim2real-rgn-")
    namespace_tags = {"sim2real": "rgn-summary", "team": "observability"}
    created = amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_RULES_FIRST, tags=namespace_tags
    )
    ctx.on_cleanup(
        lambda ws=workspace_id, n=name: amp.delete_rule_groups_namespace(workspaceId=ws, name=n)
    )
    assert created["name"] == name, f"create answered name {created['name']!r}, sent {name!r}"
    namespace_arn = (
        rf"arn:[^:]+:aps:{re.escape(ctx.region)}:{ctx.account}:"
        rf"rulegroupsnamespace/{re.escape(workspace_id)}/{re.escape(name)}"
    )
    assert re.fullmatch(namespace_arn, created["arn"]), (
        "the create answered an arn that is not this account's, region's, workspace's and namespace's"
    )

    def describe():
        return amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name)[
            "ruleGroupsNamespace"
        ]

    def compare(stage: str) -> dict:
        described = _wait_for(
            describe, lambda d: d["status"]["statusCode"] == "ACTIVE", limit_s=180
        )
        summaries = _wait_for(
            lambda: _listed(amp, workspace_id, name),
            lambda s: len(s) == 1 and s[0]["modifiedAt"] == described["modifiedAt"]
            and s[0]["status"]["statusCode"] == "ACTIVE",
            limit_s=120,
        )
        summary = summaries[0]
        for field in _FIELDS:
            assert field in summary, f"{stage}: list summary lacks {field!r}: {sorted(summary)!r}"
            assert summary[field] == described[field], (
                f"{stage}: list {field}={summary[field]!r} but describe {field}={described[field]!r}"
            )
        assert described["tags"] == namespace_tags, (
            f"{stage}: describe tags {described['tags']!r}, created with {namespace_tags!r}"
        )
        assert described["arn"] == created["arn"], (
            f"{stage}: describe arn differs from the arn the create returned"
        )
        return described

    first = compare("after create")
    assert first["data"] == _RULES_FIRST, f"after create the stored data is {first['data']!r}"

    amp.put_rule_groups_namespace(workspaceId=workspace_id, name=name, data=_RULES_SECOND)
    _wait_for(
        describe,
        lambda d: d["data"] == _RULES_SECOND and d["status"]["statusCode"] == "ACTIVE",
        limit_s=180,
    )
    second = compare("after update")
    assert second["createdAt"] == first["createdAt"], (
        f"createdAt moved from {first['createdAt']!r} to {second['createdAt']!r} on update"
    )
    assert second["modifiedAt"] > first["modifiedAt"], (
        f"modifiedAt {second['modifiedAt']!r} did not advance past {first['modifiedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
