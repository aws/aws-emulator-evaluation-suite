"""untagging-the-keys-just-tagged-restores-the-rule-tags-set-at-creation."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagging-the-keys-just-tagged-restores-the-rule-tags-set-at-creation"
GROUP = "tags"
SERVICES = ["events"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(ev, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in ev.list_tags_for_resource(ResourceARN=arn)["Tags"]}


def _listed_when(ev, arn: str, want: dict, what: str) -> dict:
    """Poll ListTagsForResource until it equals ``want``; raise naming the last listing."""
    seen: dict = {}
    for attempt in range(10):
        seen = _tag_map(ev, arn)
        if seen == want:
            return seen
        time.sleep(min(8.0, 0.5 * 2**attempt))
    raise AssertionError(f"{what}: ListTagsForResource never showed {want!r}; last listing {seen!r}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A rule on a custom bus keeps the tags it was created with: tagging two new keys adds exactly
    those, and untagging exactly those keys lists the creation-time set again, values intact.
    """
    ev = ctx.client("events")
    bus = ctx.unique_name("sim2real-tagset-bus-")
    rule = ctx.unique_name("sim2real-tagset-rule-")

    ev.create_event_bus(Name=bus, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ev.delete_event_bus(Name=bus), "ResourceNotFoundException"))

    created_with = {"sim2real": CHECK, "team": "payments", "tier": "gold"}
    rule_arn = ev.put_rule(
        Name=rule,
        EventBusName=bus,
        EventPattern='{"source": ["sim2real.tagset"]}',
        State="DISABLED",
        Tags=[{"Key": k, "Value": v} for k, v in created_with.items()],
    )["RuleArn"]
    ctx.on_cleanup(
        _teardown(lambda: ev.delete_rule(Name=rule, EventBusName=bus), "ResourceNotFoundException")
    )

    before = _listed_when(ev, rule_arn, created_with, "after PutRule with Tags")

    added = {"cost-center": "cc-0042", "stage": "canary"}
    ev.tag_resource(ResourceARN=rule_arn, Tags=[{"Key": k, "Value": v} for k, v in added.items()])
    union = _listed_when(ev, rule_arn, {**before, **added}, "after TagResource")
    assert set(union) - set(before) == set(added), (
        f"TagResource added keys {sorted(set(union) - set(before))!r}, expected {sorted(added)!r}"
    )

    ev.untag_resource(ResourceARN=rule_arn, TagKeys=sorted(added))
    restored = _listed_when(ev, rule_arn, before, "after UntagResource of the added keys")
    assert restored == created_with, (
        f"after untagging {sorted(added)!r} the rule lists {restored!r}, expected {created_with!r}"
    )

    described = ev.describe_rule(Name=rule, EventBusName=bus)
    assert described["Arn"] == rule_arn, (
        f"DescribeRule Arn {described['Arn']!r} differs from the ARN PutRule returned"
    )
    assert described["State"] == "DISABLED", f"tagging changed the rule state to {described['State']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
