"""tag-resources-alarm-at-tag-ceiling-rejected-for-that-arn-only."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-alarm-at-tag-ceiling-rejected-for-that-arn-only"
GROUP = "tagging"
SERVICES = ["cloudwatch", "resourcegroupstaggingapi"]

_CEILING = 50
_NAMESPACE = "Sim2real/TagCeiling"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the alarm's not-found code means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_alarm(ctx, cw, name: str, extra: dict[str, str]) -> str:
    """Create a no-action alarm on a custom metric carrying ``extra`` tags; return its ARN."""
    labels = [{"Key": "sim2real", "Value": CHECK}]
    labels += [{"Key": k, "Value": v} for k, v in extra.items()]
    cw.put_metric_alarm(
        AlarmName=name,
        Namespace=_NAMESPACE,
        MetricName="Depth",
        Statistic="Maximum",
        Period=60,
        EvaluationPeriods=1,
        Threshold=1.0,
        ComparisonOperator="GreaterThanThreshold",
        ActionsEnabled=False,
        Tags=labels,
    )
    ctx.on_cleanup(_teardown(lambda: cw.delete_alarms(AlarmNames=[name]), "ResourceNotFound"))
    found = cw.describe_alarms(AlarmNames=[name], AlarmTypes=["MetricAlarm"])["MetricAlarms"]
    assert len(found) == 1, f"DescribeAlarms for the new alarm returned {len(found)} alarms"
    arn = found[0]["AlarmArn"]
    pattern = rf"arn:[a-z-]+:cloudwatch:{re.escape(ctx.region)}:{ctx.account}:alarm:{re.escape(name)}"
    assert re.fullmatch(pattern, arn), f"alarm ARN has an unexpected shape: {arn!r}"
    return arn


def _native_tags(cw, arn: str, want) -> dict[str, str]:
    """CloudWatch's own tag read for ``arn``, polled until ``want(tags)`` holds."""
    deadline = time.monotonic() + 60
    while True:
        seen = {t["Key"]: t["Value"] for t in cw.list_tags_for_resource(ResourceARN=arn)["Tags"]}
        if want(seen) or time.monotonic() > deadline:
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources adding a new key to an alarm already holding 50 tags fails for that ARN alone:
    a sibling alarm in the same batch gains the key, and the full alarm keeps its 50 tags.
    """
    cw = ctx.client("cloudwatch")
    rgt = ctx.client("resourcegroupstaggingapi")

    fill = {f"slot-{i:02d}": f"v{i:02d}" for i in range(1, _CEILING)}
    full_arn = _make_alarm(ctx, cw, ctx.unique_name("sim2real-xsvc-full-"), fill)
    roomy_arn = _make_alarm(ctx, cw, ctx.unique_name("sim2real-xsvc-roomy-"), {})

    full_before = _native_tags(cw, full_arn, lambda t: len(t) == _CEILING)
    assert len(full_before) == _CEILING, (
        f"the full alarm reads back {len(full_before)} tags, expected {_CEILING}"
    )

    out = rgt.tag_resources(ResourceARNList=[full_arn, roomy_arn], Tags={"overflow": "yes"})
    failed = out["FailedResourcesMap"]
    assert set(failed) == {full_arn}, (
        f"FailedResourcesMap names {len(failed)} ARN(s); the full alarm listed: {full_arn in failed}"
    )
    info = failed[full_arn]
    assert info == {"StatusCode": 400, "ErrorCode": "InvalidParameterValue"}, (
        f"the full alarm's failure entry was {info!r}"
    )

    roomy = _native_tags(cw, roomy_arn, lambda t: t.get("overflow") == "yes")
    assert roomy.get("overflow") == "yes", (
        f"the sibling alarm's tags after the batch lack the new key: {sorted(roomy)!r}"
    )
    full_after = _native_tags(cw, full_arn, lambda t: t == full_before)
    assert full_after == full_before, (
        f"the refused alarm's tags changed: {len(full_after)} tags, "
        f"new key present: {'overflow' in full_after}"
    )

    # Replacing the value of a key the alarm already holds does not raise its tag count.
    redo = rgt.tag_resources(ResourceARNList=[full_arn], Tags={"slot-07": "replaced"})
    assert redo["FailedResourcesMap"] == {}, (
        f"overwriting an existing key failed: {redo['FailedResourcesMap']!r}"
    )
    final = _native_tags(cw, full_arn, lambda t: t.get("slot-07") == "replaced")
    assert final.get("slot-07") == "replaced" and len(final) == _CEILING, (
        f"after the overwrite the alarm holds {len(final)} tags, slot-07={final.get('slot-07')!r}"
    )
    assert "overflow" not in final, "the refused key appeared on the full alarm later"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
