"""put-rule-groups-namespace-unknown-name-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-rule-groups-namespace-unknown-name-rejected"
GROUP = "validation"
SERVICES = ["amp"]

_RULES = b"""groups:
  - name: unknown-name-probe
    rules:
      - record: probe:unknown:sum
        expr: sum(up)
"""


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _await(read, good, *, within_s: float, every_s: float = 2.0):
    """Poll ``read`` until ``good`` holds; raise with the last value after ``within_s``."""
    limit = time.monotonic() + within_s
    last = read()
    while not good(last):
        if time.monotonic() > limit:
            raise AssertionError(f"not reached within {within_s}s; last read {last!r}")
        time.sleep(every_s)
        last = read()
    return last


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutRuleGroupsNamespace only updates: naming a namespace the workspace does not hold is
    refused with ResourceNotFoundException and creates nothing, while the same call on a created
    namespace succeeds.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-unk-"), tags={"sim2real": "rgn-unknown"}
    )["workspaceId"]
    ctx.on_cleanup(lambda ws=workspace_id: amp.delete_workspace(workspaceId=ws))
    assert re.fullmatch(
        r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", workspace_id
    ), f"workspace id is not ws- and a UUID ({len(workspace_id)} chars)"
    _await(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        within_s=180,
    )

    known = ctx.unique_name("sim2real-rgn-known-")
    amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=known, data=_RULES, tags={"sim2real": "rgn-unknown"}
    )
    ctx.on_cleanup(
        lambda ws=workspace_id, n=known: amp.delete_rule_groups_namespace(workspaceId=ws, name=n)
    )
    _await(
        lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=known)[
            "ruleGroupsNamespace"
        ]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        within_s=180,
    )

    unknown = ctx.unique_name("sim2real-rgn-absent-")
    got = _refusal(
        lambda: amp.put_rule_groups_namespace(workspaceId=workspace_id, name=unknown, data=_RULES)
    )
    assert got == ("ResourceNotFoundException", "Rule groups namespace not found."), (
        f"put on a namespace never created answered {got!r}"
    )

    read_back = _refusal(
        lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=unknown)
    )
    assert read_back == ("ResourceNotFoundException", "Rule groups namespace not found."), (
        f"describe of the refused name answered {read_back!r}"
    )
    pages = amp.get_paginator("list_rule_groups_namespaces").paginate(workspaceId=workspace_id)
    names = {s["name"] for page in pages for s in page["ruleGroupsNamespaces"]}
    assert unknown not in names, f"the refused put left a namespace behind; listed {sorted(names)!r}"
    assert known in names, f"the created namespace is missing from the list {sorted(names)!r}"

    accepted = amp.put_rule_groups_namespace(workspaceId=workspace_id, name=known, data=_RULES)
    assert accepted["name"] == known, f"put on the created namespace answered {accepted!r}"
    assert accepted["status"]["statusCode"] in ("UPDATING", "ACTIVE"), (
        f"put on the created namespace started in {accepted['status']!r}"
    )
    _await(
        lambda: amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=known)[
            "ruleGroupsNamespace"
        ]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        within_s=180,
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
