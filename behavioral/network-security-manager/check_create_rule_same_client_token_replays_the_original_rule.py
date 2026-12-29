"""create-rule-same-client-token-replays-the-original-rule."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rule-same-client-token-replays-the-original-rule"
GROUP = "idempotency"
SERVICES = ["network-security-manager"]

_RULE_ID = re.compile(r"[a-z0-9]{1,64}")
SETTLE_READS = 4
SETTLE_GAP_S = 5.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids_named(nsm, name: str, ctx) -> set:
    """Every rule id whose name is ``name``, across all ListRules pages."""
    found, token = set(), None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = nsm.list_rules(**kwargs)
        found |= {r["ruleId"] for r in page["rules"] if r["ruleName"] == name}
        token = page.get("nextToken")
        if not token:
            return found
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("ran out of time paging ListRules")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CreateRule retried with the same clientToken and identical parameters answers with
    the first call's rule and creates no second rule, so a retried create is safe.

    Reference: https://docs.aws.amazon.com/network-security-manager/latest/APIReference/API_CreateRule.html
    """
    nsm = ctx.client("network-security-manager")
    name = ctx.unique_name("sim2real-behav-nsm-idem-")
    token = ctx.unique_name("sim2real-idem-tok-")
    request = {
        "ruleName": name,
        "firewallType": "WAF",
        "ruleType": "CONFIGURATION",
        "configuration": {"DefaultAction": {"Block": {}}},
        "isPublished": True,
        "clientToken": token,
    }

    original = nsm.create_rule(**request)
    ctx.on_cleanup(
        _teardown(
            lambda a=original["ruleArn"]: nsm.delete_rule(ruleIdentifier=a),
            "ResourceNotFoundException",
        )
    )
    first_id = original["ruleId"]
    assert _RULE_ID.fullmatch(first_id), f"ruleId {first_id!r} does not match [a-z0-9]{{1,64}}"
    arn_form = rf"arn:[^:]+:network-security-manager:{re.escape(ctx.region)}:{ctx.account}:.+"
    assert re.fullmatch(arn_form, original["ruleArn"]), (
        f"ruleArn has an unexpected form: {original['ruleArn']!r}"
    )

    replay = nsm.create_rule(**request)
    ctx.on_cleanup(
        _teardown(
            lambda a=replay["ruleArn"]: nsm.delete_rule(ruleIdentifier=a),
            "ResourceNotFoundException",
        )
    )

    assert replay["ruleId"] == first_id, (
        f"the retried create answered ruleId {replay['ruleId']!r}, expected the original {first_id!r}"
    )
    assert replay["ruleArn"] == original["ruleArn"], "the retried create answered a different ruleArn"
    assert replay["version"] == original["version"] == "1", (
        f"versions were {original['version']!r} then {replay['version']!r}; expected '1' both times"
    )
    assert replay["configuration"] == {"DefaultAction": {"Block": {}}}, (
        f"the retried create answered configuration {replay['configuration']!r}"
    )

    stored = nsm.get_rule(ruleIdentifier=original["ruleArn"])
    assert stored["version"] == "1" and stored["status"] == "ACTIVE", (
        f"the stored rule reads version {stored['version']!r}, status {stored['status']!r}; "
        "a retry must not publish a new version"
    )

    # The listing may show a rule late: wait until the original is listed, then keep reading
    # over a settle window; every read lists the original alone.
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    listed = _ids_named(nsm, name, ctx)
    while first_id not in listed:
        if time.monotonic() > deadline:
            raise AssertionError(f"ListRules never listed the rule {first_id!r}; saw {sorted(listed)!r}")
        time.sleep(2)
        listed = _ids_named(nsm, name, ctx)
    reads = [listed]
    for _ in range(SETTLE_READS):
        time.sleep(SETTLE_GAP_S)
        reads.append(_ids_named(nsm, name, ctx))
    assert all(r == {first_id} for r in reads), (
        f"ListRules listed {[len(r) for r in reads]!r} rule(s) named after this create over "
        f"{SETTLE_READS + 1} reads, expected only the original every time"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
