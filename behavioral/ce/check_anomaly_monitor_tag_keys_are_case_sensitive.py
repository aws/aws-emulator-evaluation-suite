"""anomaly-monitor-tag-keys-are-case-sensitive."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anomaly-monitor-tag-keys-are-case-sensitive"
GROUP = "tagging"
SERVICES = ["ce"]


_SERVICE_MONITOR = {"MonitorType": "DIMENSIONAL", "MonitorDimension": "SERVICE"}
#: Returned while the account's single dimensional SERVICE monitor is held by another create.
_SLOT_TAKEN = "Limit exceeded on dimensional spend monitor creation"


def _create_monitor(ce, name: str, resource_tags: list) -> str:
    """Create a SERVICE monitor, backing off while the account's one such monitor slot is taken."""
    delay = 2.0
    for attempt in range(10):
        try:
            return ce.create_anomaly_monitor(
                AnomalyMonitor={"MonitorName": name, **_SERVICE_MONITOR}, ResourceTags=resource_tags
            )["MonitorArn"]
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _SLOT_TAKEN or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable: the create loop returns or raises")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tag_map(ce, arn: str, expected: dict) -> dict:
    """The monitor's tags, re-read for a few seconds while a recent tag change is still landing."""
    for _ in range(10):
        listed = ce.list_tags_for_resource(ResourceArn=arn)["ResourceTags"]
        found = {t["Key"]: t["Value"] for t in listed}
        if found == expected:
            break
        time.sleep(1)
    return found


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Anomaly monitor tag keys are case sensitive: keys differing only in case are separate tags,
    and tagging or untagging one spelling leaves the other spellings and their values untouched.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_CreateAnomalyMonitor.html
    """
    ce = ctx.client("ce")
    name = ctx.unique_name("sim2real-ce-casekeys-")
    arn = _create_monitor(ce, name, [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "Stage", "Value": "upper-initial"},
        {"Key": "stage", "Value": "lower"},
    ])
    ctx.on_cleanup(_teardown(lambda a=arn: ce.delete_anomaly_monitor(MonitorArn=a),
                             "UnknownMonitorException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:ce::{ctx.account}:anomalymonitor/[0-9a-f-]+", arn), (
        f"CreateAnomalyMonitor returned a MonitorArn not of the anomalymonitor form: {len(arn)} chars"
    )

    want = {"sim2real": CHECK, "Stage": "upper-initial", "stage": "lower"}
    created = _tag_map(ce, arn, want)
    assert created == want, (
        f"tags read back after create: {created!r}"
    )

    # A third spelling is a new key; it must not overwrite either existing one.
    ce.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "STAGE", "Value": "all-caps"}])
    want = {"sim2real": CHECK, "Stage": "upper-initial", "stage": "lower", "STAGE": "all-caps"}
    added = _tag_map(ce, arn, want)
    assert added == want, f"tags after tagging the all-caps spelling: {added!r}"

    # Values keep their case: replacing one key's value with a case variant is a real change.
    ce.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "Stage", "Value": "UPPER-INITIAL"}])
    want = {"sim2real": CHECK, "Stage": "UPPER-INITIAL", "stage": "lower", "STAGE": "all-caps"}
    revalued = _tag_map(ce, arn, want)
    assert revalued == want, f"tags after a case-only change of the Stage value: {revalued!r}"

    ce.untag_resource(ResourceArn=arn, ResourceTagKeys=["stage"])
    want = {"sim2real": CHECK, "Stage": "UPPER-INITIAL", "STAGE": "all-caps"}
    remaining = _tag_map(ce, arn, want)
    assert remaining == want, (
        f"untagging the lower-case key alone left: {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
