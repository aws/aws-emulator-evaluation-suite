"""list-topic-rules-item-agrees-with-get-topic-rule."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-topic-rules-item-agrees-with-get-topic-rule"
GROUP = "topic-rule-listing"
SERVICES = ["iot"]


def _listed(iot, topic: str, **filters) -> dict[str, dict]:
    """Every ListTopicRules item for ``topic``, keyed by rule name, across all pages."""
    items: dict[str, dict] = {}
    kwargs: dict = {"topic": topic, **filters}
    for _ in range(20):
        page = iot.list_topic_rules(**kwargs)
        for r in page.get("rules", []):
            items[r["ruleName"]] = r
        token = page.get("nextToken")
        if not token:
            return items
        kwargs["nextToken"] = token
    raise AssertionError("the topic listing never ended after 20 pages")


def _settled(iot, topic: str, want: dict[str, bool], **filters) -> dict[str, dict]:
    """Poll the listing until it holds exactly the rules in ``want`` with those disabled flags."""
    deadline = time.monotonic() + 90
    while True:
        items = _listed(iot, topic, **filters)
        if {n: r.get("ruleDisabled") for n, r in items.items()} == want:
            return items
        if time.monotonic() > deadline:
            seen = {n: r.get("ruleDisabled") for n, r in items.items()}
            raise AssertionError(f"listing settled on {seen!r}, expected {want!r}")
        time.sleep(2)


def _agree(iot, item: dict, arn_prefix: str, topic: str) -> None:
    """The list item and GetTopicRule report the same name, ARN, creation time and state."""
    name = item["ruleName"]
    got = iot.get_topic_rule(ruleName=name)
    rule = got["rule"]
    assert got["ruleArn"] == item["ruleArn"] == f"{arn_prefix}{name}", (
        f"{name}: get ruleArn {got['ruleArn']!r}, list ruleArn {item['ruleArn']!r}"
    )
    assert rule["ruleName"] == name, f"get ruleName {rule['ruleName']!r}, list {name!r}"
    assert rule["createdAt"] == item["createdAt"], (
        f"{name}: get createdAt {rule['createdAt']!r}, list createdAt {item['createdAt']!r}"
    )
    assert rule["ruleDisabled"] is item["ruleDisabled"], (
        f"{name}: get ruleDisabled {rule['ruleDisabled']!r}, list {item['ruleDisabled']!r}"
    )
    assert item["topicPattern"] == topic, f"{name}: topicPattern {item['topicPattern']!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListTopicRules item and GetTopicRule agree on ruleArn, ruleName, createdAt and
    ruleDisabled for the same rule, before and after DisableTopicRule and EnableTopicRule.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-ag").replace("-", "_")
    topic = f"sim2real/{stem}/status"
    arn_prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}:rule/"
    on_name, off_name = f"{stem}_on", f"{stem}_off"
    for name, disabled in ((on_name, False), (off_name, True)):
        iot.create_topic_rule(
            ruleName=name,
            topicRulePayload={
                "sql": f"SELECT state FROM '{topic}'",
                "actions": [],
                "ruleDisabled": disabled,
            },
            tags=f"sim2real={CHECK}",
        )
        ctx.on_cleanup(lambda n=name: iot.delete_topic_rule(ruleName=n))

    items = _settled(iot, topic, {on_name: False, off_name: True})
    for item in items.values():
        _agree(iot, item, arn_prefix, topic)
    created = {n: items[n]["createdAt"] for n in items}

    only_disabled = _listed(iot, topic, ruleDisabled=True)
    assert set(only_disabled) == {off_name}, (
        f"ruleDisabled=true listed {sorted(only_disabled)!r}, expected only the disabled rule"
    )

    iot.disable_topic_rule(ruleName=on_name)
    iot.enable_topic_rule(ruleName=off_name)
    items = _settled(iot, topic, {on_name: True, off_name: False})
    for item in items.values():
        _agree(iot, item, arn_prefix, topic)
        assert item["createdAt"] == created[item["ruleName"]], (
            f"{item['ruleName']}: createdAt moved from {created[item['ruleName']]!r} "
            f"to {item['createdAt']!r} on a state toggle"
        )

    only_enabled = _listed(iot, topic, ruleDisabled=False)
    assert set(only_enabled) == {off_name}, (
        f"ruleDisabled=false listed {sorted(only_enabled)!r}, expected only the re-enabled rule"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
