"""create-anomaly-monitor-padded-reserved-tag-prefix-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-anomaly-monitor-padded-reserved-tag-prefix-rejected"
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


def _monitor_names(ctx, ce) -> set:
    """Every monitor name in the account, following NextPageToken until it is absent."""
    names: set = set()
    kwargs: dict = {}
    while (ctx.time_left() or 900.0) > 30:
        page = ce.get_anomaly_monitors(**kwargs)
        names.update(m["MonitorName"] for m in page["AnomalyMonitors"])
        token = page.get("NextPageToken")
        if not token:
            return names
        kwargs = {"NextPageToken": token}
    raise AssertionError(f"ran out of time paging GetAnomalyMonitors after {len(names)} names")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAnomalyMonitor refuses a tag key that starts with the reserved aws: prefix once its
    leading spaces are trimmed, and creates no monitor; the same key without the prefix is accepted.

    Reference: https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_CreateAnomalyMonitor.html
    """
    ce = ctx.client("ce")

    refused_name = ctx.unique_name("sim2real-ce-awspfx-no-")
    try:
        leaked = _create_monitor(
            ce, refused_name, [{"Key": "sim2real", "Value": CHECK}, {"Key": "  aws:owner", "Value": "x"}]
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(_teardown(lambda a=leaked: ce.delete_anomaly_monitor(MonitorArn=a),
                                 "UnknownMonitorException"))
        raise AssertionError("a padded aws: tag key was accepted and a monitor was created")
    assert got == ("ValidationException", "System tags cannot be added/updated by requester"), (
        f"padded reserved key gave {got!r}"
    )

    # Positive control: the legal neighbour, the same key without the reserved prefix.
    ok_name = ctx.unique_name("sim2real-ce-awspfx-ok-")
    arn = _create_monitor(ce, ok_name, [{"Key": "sim2real", "Value": CHECK}, {"Key": "  owner", "Value": "x"}])
    ctx.on_cleanup(_teardown(lambda a=arn: ce.delete_anomaly_monitor(MonitorArn=a),
                             "UnknownMonitorException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:ce::{ctx.account}:anomalymonitor/[0-9a-f-]+", arn), (
        f"CreateAnomalyMonitor returned a MonitorArn not of the anomalymonitor form: {len(arn)} chars"
    )

    for _ in range(10):  # a new monitor can take a moment to appear in the listing
        names = _monitor_names(ctx, ce)
        if ok_name in names:
            break
        time.sleep(1)
    assert ok_name in names, "the accepted monitor is missing from GetAnomalyMonitors"
    assert refused_name not in names, "the refused request left a monitor behind"
    want = {"sim2real": CHECK, "owner": "x"}
    for _ in range(10):  # tags of a new monitor can take a moment to reach ListTagsForResource
        tagged = {t["Key"]: t["Value"] for t in ce.list_tags_for_resource(ResourceArn=arn)["ResourceTags"]}
        if tagged == want:
            break
        time.sleep(1)
    assert tagged == want, f"tags of the accepted monitor: {tagged!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
