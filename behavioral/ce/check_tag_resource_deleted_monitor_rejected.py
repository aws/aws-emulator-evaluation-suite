"""tag-resource-deleted-monitor-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-deleted-monitor-rejected"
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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once an anomaly monitor is deleted, TagResource and ListTagsForResource on its ARN are refused
    as not found, while the same calls succeeded on the live monitor.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_TagResource.html
    """
    ce = ctx.client("ce")
    name = ctx.unique_name("sim2real-ce-deadtag-")
    arn = _create_monitor(ce, name, [{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda a=arn: ce.delete_anomaly_monitor(MonitorArn=a),
                             "UnknownMonitorException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:ce::{ctx.account}:anomalymonitor/[0-9a-f-]+", arn), (
        f"CreateAnomalyMonitor returned a MonitorArn not of the anomalymonitor form: {len(arn)} chars"
    )

    # Positive control: the identical TagResource succeeds while the monitor exists.
    ce.tag_resource(ResourceArn=arn, ResourceTags=[{"Key": "phase", "Value": "live"}])
    want = {"sim2real": CHECK, "phase": "live"}
    for _ in range(10):  # a fresh tag can take a moment to reach ListTagsForResource
        live = {t["Key"]: t["Value"] for t in ce.list_tags_for_resource(ResourceArn=arn)["ResourceTags"]}
        if live == want:
            break
        time.sleep(1)
    assert live == want, f"tags on the live monitor: {live!r}"

    ce.delete_anomaly_monitor(MonitorArn=arn)
    # A read by the dead ARN answers with an empty list rather than a refusal.
    for _ in range(10):  # the delete can take a moment to reach every reader
        gone = ce.get_anomaly_monitors(MonitorArnList=[arn])["AnomalyMonitors"]
        if not gone:
            break
        time.sleep(1)
    assert gone == [], f"GetAnomalyMonitors still lists {len(gone)} monitor(s) for the deleted ARN"

    got = _refusal(lambda: ce.tag_resource(
        ResourceArn=arn, ResourceTags=[{"Key": "phase", "Value": "deleted"}]
    ))
    assert got == ("ResourceNotFoundException", "Resource not found"), (
        f"tagging the deleted monitor gave {(got[0], (got[1] or '').replace(arn, '<arn>'))!r}"
    )

    got = _refusal(lambda: ce.list_tags_for_resource(ResourceArn=arn))
    assert got == ("ResourceNotFoundException", "Resource not found"), (
        f"listing tags of the deleted monitor gave {(got[0], (got[1] or '').replace(arn, '<arn>'))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
