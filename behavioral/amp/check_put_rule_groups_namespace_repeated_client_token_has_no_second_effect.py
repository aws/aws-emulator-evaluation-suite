"""put-rule-groups-namespace-repeated-client-token-has-no-second-effect."""
from __future__ import annotations

import re
import time
import uuid

from behavioral_harness import tags

CHECK = "put-rule-groups-namespace-repeated-client-token-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["amp"]

_ORIGINAL = b"""groups:
  - name: token-probe
    rules:
      - record: probe:token:original
        expr: max(up)
"""

_REPLACEMENT = b"""groups:
  - name: token-probe
    rules:
      - record: probe:token:replacement
        expr: min(up)
"""


def _steady(read, unchanged, *, span_s: float, gap_s: float = 2.0):
    """Read across ``span_s`` seconds; every value must satisfy ``unchanged``; return the last."""
    end = time.monotonic() + span_s
    seen = read()
    while True:
        assert unchanged(seen), f"the namespace changed while it was held: {seen!r}"
        if time.monotonic() > end:
            return seen
        time.sleep(gap_s)
        seen = read()


def _settle(read, ok, *, limit_s: float, gap_s: float = 2.0):
    """Repeat ``read`` until ``ok`` accepts its value; past ``limit_s`` raise with that value."""
    end = time.monotonic() + limit_s
    seen = read()
    while not ok(seen):
        if time.monotonic() > end:
            raise AssertionError(f"no settled read within {limit_s}s; last was {seen!r}")
        time.sleep(gap_s)
        seen = read()
    return seen


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Repeating PutRuleGroupsNamespace with the same client token and data answers as the first
    call did and leaves modifiedAt where the first call put it; a fresh token updates again.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-tok-"), tags={"sim2real": "rgn-token"}
    )["workspaceId"]
    ctx.on_cleanup(lambda ws=workspace_id: amp.delete_workspace(workspaceId=ws))
    assert re.fullmatch(
        r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", workspace_id
    ), f"workspace id is not ws- and a UUID ({len(workspace_id)} chars)"
    _settle(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        limit_s=180,
    )

    name = ctx.unique_name("sim2real-rgn-tok-")
    amp.create_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_ORIGINAL, tags={"sim2real": "rgn-token"}
    )
    ctx.on_cleanup(
        lambda ws=workspace_id, n=name: amp.delete_rule_groups_namespace(workspaceId=ws, name=n)
    )

    def stored():
        return amp.describe_rule_groups_namespace(workspaceId=workspace_id, name=name)[
            "ruleGroupsNamespace"
        ]

    _settle(stored, lambda d: d["status"]["statusCode"] == "ACTIVE", limit_s=180)

    token = str(uuid.uuid4())
    began = time.monotonic()
    first = amp.put_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_REPLACEMENT, clientToken=token
    )
    assert first["name"] == name, f"the put answered name {first['name']!r}, sent {name!r}"
    namespace_arn = (
        rf"arn:[^:]+:aps:{re.escape(ctx.region)}:{ctx.account}:"
        rf"rulegroupsnamespace/{re.escape(workspace_id)}/{re.escape(name)}"
    )
    assert re.fullmatch(namespace_arn, first["arn"]), (
        "the put answered an arn that is not this account's, region's, workspace's and namespace's"
    )
    after_first = _settle(
        stored,
        lambda d: d["data"] == _REPLACEMENT and d["status"]["statusCode"] == "ACTIVE",
        limit_s=180,
    )
    update_s = time.monotonic() - began

    repeat = amp.put_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_REPLACEMENT, clientToken=token
    )
    for field in ("arn", "name"):
        assert repeat[field] == first[field], (
            f"the repeated call answered {field}={repeat[field]!r}, the first {first[field]!r}"
        )
    after_repeat = _steady(
        stored,
        lambda d: d["modifiedAt"] == after_first["modifiedAt"] and d["data"] == _REPLACEMENT,
        span_s=min(max(10.0, 2 * update_s), 180.0),
    )
    assert after_repeat["status"]["statusCode"] == "ACTIVE", (
        f"after the hold the namespace is {after_repeat['status']!r}"
    )

    amp.put_rule_groups_namespace(
        workspaceId=workspace_id, name=name, data=_REPLACEMENT, clientToken=str(uuid.uuid4())
    )
    after_fresh = _settle(
        stored,
        lambda d: d["status"]["statusCode"] == "ACTIVE"
        and d["modifiedAt"] != after_first["modifiedAt"],
        limit_s=180,
    )
    assert after_fresh["modifiedAt"] > after_first["modifiedAt"], (
        f"a fresh token left modifiedAt at {after_fresh['modifiedAt']!r}, "
        f"first update was {after_first['modifiedAt']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
