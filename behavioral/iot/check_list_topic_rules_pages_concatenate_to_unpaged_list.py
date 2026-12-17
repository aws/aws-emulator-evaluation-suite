"""list-topic-rules-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "list-topic-rules-pages-concatenate-to-unpaged-list"
GROUP = "topic-rule-listing"
SERVICES = ["iot"]

_RULE_COUNT = 3


def _walk(iot, topic: str, page_size: int | None) -> tuple[list[str], list[int]]:
    """Rule names across every page for ``topic`` and the size of each page."""
    names: list[str] = []
    sizes: list[int] = []
    kwargs: dict = {"topic": topic}
    if page_size is not None:
        kwargs["maxResults"] = page_size
    for _ in range(20):
        page = iot.list_topic_rules(**kwargs)
        rules = page.get("rules", [])
        sizes.append(len(rules))
        names.extend(r["ruleName"] for r in rules)
        token = page.get("nextToken")
        if not token:
            return names, sizes
        kwargs["nextToken"] = token
    raise AssertionError(f"listing for the topic never ended after 20 pages; sizes {sizes!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListTopicRules paged one rule at a time returns, concatenated, exactly the unpaged list
    for the topic, each rule once, so a client following nextToken neither skips nor repeats.
    """
    iot = ctx.client("iot")
    stem = ctx.unique_name("sim2real-pg").replace("-", "_")
    topic = f"sim2real/{stem}/readings"
    created: list[str] = []
    for i in range(_RULE_COUNT):
        name = f"{stem}_r{i}"
        iot.create_topic_rule(
            ruleName=name,
            topicRulePayload={
                "sql": f"SELECT temperature FROM '{topic}'",
                "description": f"paging member {i}",
                "actions": [],
                "ruleDisabled": False,
            },
            tags=f"sim2real={CHECK}",
        )
        ctx.on_cleanup(lambda n=name: iot.delete_topic_rule(ruleName=n))
        created.append(name)

    # The rule listing may show a new rule late: wait until every created rule is listed.
    deadline = time.monotonic() + 90
    while True:
        unpaged, unpaged_sizes = _walk(iot, topic, None)
        if set(created) <= set(unpaged):
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after 90 s the topic listing holds {sorted(unpaged)!r}, not all of {created!r}"
            )
        time.sleep(2)

    assert sorted(unpaged) == sorted(created), (
        f"the listing filtered to the check's own topic returned {sorted(unpaged)!r}, "
        f"expected exactly {sorted(created)!r}"
    )

    paged, sizes = _walk(iot, topic, 1)
    assert all(s <= 1 for s in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    assert len(paged) == len(set(paged)), f"a rule appeared on two pages: {paged!r}"
    assert paged == unpaged, (
        f"pages concatenated to {paged!r}, but the unpaged listing is {unpaged!r}"
    )
    assert sum(1 for s in sizes if s == 1) == _RULE_COUNT, (
        f"expected {_RULE_COUNT} one-rule pages, page sizes were {sizes!r}"
    )

    two_paged, two_sizes = _walk(iot, topic, 2)
    assert all(s <= 2 for s in two_sizes), f"maxResults=2 returned pages of sizes {two_sizes!r}"
    assert two_paged == unpaged, (
        f"two-rule pages concatenated to {two_paged!r}, unpaged listing is {unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
