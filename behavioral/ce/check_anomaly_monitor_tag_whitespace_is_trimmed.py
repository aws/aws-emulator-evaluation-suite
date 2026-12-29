"""anomaly-monitor-tag-whitespace-is-trimmed."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anomaly-monitor-tag-whitespace-is-trimmed"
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
    """CreateAnomalyMonitor stores tag keys and values with leading and trailing spaces trimmed,
    keeps inner spaces, and the trimmed key is the one UntagResource then removes.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_CreateAnomalyMonitor.html
    """
    ce = ctx.client("ce")
    name = ctx.unique_name("sim2real-ce-trimtags-")
    arn = _create_monitor(ce, name, [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "  owner team ", "Value": "   platform group  "},
        {"Key": "tier", "Value": " gold"},
    ])
    ctx.on_cleanup(_teardown(lambda a=arn: ce.delete_anomaly_monitor(MonitorArn=a),
                             "UnknownMonitorException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:ce::{ctx.account}:anomalymonitor/[0-9a-f-]+", arn), (
        f"CreateAnomalyMonitor returned a MonitorArn not of the anomalymonitor form: {len(arn)} chars"
    )

    want = {"sim2real": CHECK, "owner team": "platform group", "tier": "gold"}
    stored = _tag_map(ce, arn, want)
    assert stored == want, (
        f"tags read back after a create with padded keys and values: {stored!r}"
    )

    ce.untag_resource(ResourceArn=arn, ResourceTagKeys=["owner team"])
    want = {"sim2real": CHECK, "tier": "gold"}
    after = _tag_map(ce, arn, want)
    assert after == want, (
        f"untagging the trimmed key left: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
