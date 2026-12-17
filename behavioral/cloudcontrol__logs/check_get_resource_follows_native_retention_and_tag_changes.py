"""get-resource-follows-native-retention-and-tag-changes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-follows-native-retention-and-tag-changes"
GROUP = "read-current-state"
SERVICES = ["cloudcontrol", "logs"]

_TYPE = "AWS::Logs::LogGroup"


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


def _wait_for(read, ok, what, budget_s=60.0):
    """Read until ``ok(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _model(cc, name):
    """The Properties document Cloud Control's GetResource reports for log group ``name``."""
    desc = cc.get_resource(TypeName=_TYPE, Identifier=name)["ResourceDescription"]
    assert desc["Identifier"] == name, f"GetResource answered for {desc['Identifier']!r}"
    return json.loads(desc["Properties"])


def _native(logs, name):
    """DescribeLogGroups' row for exactly ``name``."""
    rows = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
            if g["logGroupName"] == name]
    assert len(rows) == 1, f"DescribeLogGroups found {len(rows)} groups named {name!r}"
    return rows[0]


def _tag_map(model):
    return {t["Key"]: t["Value"] for t in model.get("Tags", [])}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Cloud Control reads a log group's live state: retention and tags that CloudWatch Logs changes
    after creation show up in GetResource, and a removed retention policy and tag disappear from it.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-read.html
    """
    cc = ctx.client("cloudcontrol")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-ccread-")

    logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK, "phase": "initial"})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=name),
                             "ResourceNotFoundException"))
    logs.put_retention_policy(logGroupName=name, retentionInDays=3)

    first = _wait_for(lambda: _model(cc, name),
                      lambda m: m.get("RetentionInDays") == 3 and _tag_map(m).get("phase"),
                      "GetResource reporting the initial retention and tags")
    assert _tag_map(first) == {"sim2real": CHECK, "phase": "initial"}, (
        f"GetResource tags {_tag_map(first)!r}, expected the two set at creation"
    )
    native = _native(logs, name)
    assert first.get("Arn") == native["arn"], (
        f"GetResource Arn {first.get('Arn')!r} differs from DescribeLogGroups {native['arn']!r}"
    )
    assert first.get("LogGroupClass") == native["logGroupClass"], (
        f"GetResource LogGroupClass {first.get('LogGroupClass')!r}, "
        f"DescribeLogGroups {native['logGroupClass']!r}"
    )

    # Mutate through CloudWatch Logs only; Cloud Control must report the new state, not a cache.
    arn_no_star = native["logGroupArn"]
    logs.put_retention_policy(logGroupName=name, retentionInDays=14)
    logs.tag_resource(resourceArn=arn_no_star, tags={"owner": "team-a"})
    logs.untag_resource(resourceArn=arn_no_star, tagKeys=["phase"])
    second = _wait_for(lambda: _model(cc, name),
                       lambda m: m.get("RetentionInDays") == 14 and "phase" not in _tag_map(m)
                       and "owner" in _tag_map(m),
                       "GetResource reporting retention 14 and the retagged set")
    assert _tag_map(second) == {"sim2real": CHECK, "owner": "team-a"}, (
        f"after tag and untag GetResource reports {_tag_map(second)!r}"
    )
    assert second.get("LogGroupName") == name, (
        f"GetResource LogGroupName {second.get('LogGroupName')!r}, expected {name!r}"
    )

    logs.delete_retention_policy(logGroupName=name)
    _wait_for(lambda: _native(logs, name), lambda g: "retentionInDays" not in g,
              "DescribeLogGroups dropping retentionInDays after DeleteRetentionPolicy")
    third = _wait_for(lambda: _model(cc, name), lambda m: "RetentionInDays" not in m,
                      "GetResource dropping RetentionInDays after DeleteRetentionPolicy")
    assert third.get("Arn") == native["arn"], (
        f"the log group's Arn changed to {third.get('Arn')!r} across in-place changes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
