"""list-log-anomaly-detectors-item-matches-get-and-deleted-detector-get-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-log-anomaly-detectors-item-matches-get-and-deleted-detector-get-rejected"
GROUP = "anomaly-detection"
SERVICES = ["logs"]

_FIELDS = (
    "anomalyDetectorStatus", "anomalyVisibilityTime", "creationTimeStamp", "detectorName",
    "evaluationFrequency", "filterPattern", "kmsKeyId", "lastModifiedTimeStamp",
    "logGroupArnList",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _listed(logs, group_arn: str) -> dict[str, dict]:
    found: dict[str, dict] = {}
    token = None
    while True:
        kwargs = {"filterLogGroupArn": group_arn}
        if token:
            kwargs["nextToken"] = token
        page = logs.list_log_anomaly_detectors(**kwargs)
        for d in page.get("anomalyDetectors", []):
            found[d["anomalyDetectorArn"]] = d
        token = page.get("nextToken")
        if not token:
            return found


def _agreeing(logs, group_arn: str, arn: str, budget_s: float = 90.0) -> dict:
    """Poll until the listed detector and GetLogAnomalyDetector agree on every field."""
    deadline = time.monotonic() + budget_s
    while True:
        item = _listed(logs, group_arn).get(arn)
        got = logs.get_log_anomaly_detector(anomalyDetectorArn=arn)
        diff = None if item is None else {
            f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)
        }
        if diff == {}:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"list and get of the detector never agreed in {budget_s}s: "
                f"{'not listed' if item is None else diff!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListLogAnomalyDetectors reports a detector as GetLogAnomalyDetector does, before and after an
    update; once deleted, its Get is refused with the ARN named and the listing drops it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_ListLogAnomalyDetectors.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-lad-lg-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    group_arn = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["arn"]
    group_arn = group_arn.removesuffix(":*")

    name = ctx.unique_name("sim2real-lad-")
    arn = logs.create_log_anomaly_detector(
        logGroupArnList=[group_arn], detectorName=name, evaluationFrequency="FIVE_MIN",
        filterPattern="ERROR", anomalyVisibilityTime=14, tags={"sim2real": CHECK},
    )["anomalyDetectorArn"]
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_anomaly_detector(anomalyDetectorArn=arn),
                             "ResourceNotFoundException"))

    got = _agreeing(logs, group_arn, arn)
    sent = {"detectorName": name, "evaluationFrequency": "FIVE_MIN", "filterPattern": "ERROR",
            "anomalyVisibilityTime": 14, "logGroupArnList": [group_arn]}
    wrong = {k: got.get(k) for k, v in sent.items() if got.get(k) != v}
    assert wrong == {}, f"the created detector reads back {wrong!r}, sent {sent!r}"

    logs.update_log_anomaly_detector(
        anomalyDetectorArn=arn, enabled=True, evaluationFrequency="TEN_MIN",
        filterPattern="WARN", anomalyVisibilityTime=21,
    )
    deadline = time.monotonic() + 90
    while True:
        got = _agreeing(logs, group_arn, arn)
        if got.get("evaluationFrequency") == "TEN_MIN":
            break
        assert time.monotonic() < deadline, (
            f"detector still reads evaluationFrequency {got.get('evaluationFrequency')!r}"
        )
        time.sleep(2)
    assert (got.get("filterPattern"), got.get("anomalyVisibilityTime")) == ("WARN", 21), (
        f"updated detector reads filterPattern {got.get('filterPattern')!r} "
        f"visibility {got.get('anomalyVisibilityTime')!r}, sent 'WARN' 21"
    )
    assert got["detectorName"] == name, f"the update renamed the detector to {got['detectorName']!r}"

    logs.delete_log_anomaly_detector(anomalyDetectorArn=arn)
    refused = _refusal(lambda: logs.get_log_anomaly_detector(anomalyDetectorArn=arn))
    assert refused == ("ResourceNotFoundException",
                       f"The specified ARN does not exist or already deleted : {arn}"), (
        f"GetLogAnomalyDetector on the deleted detector answered {refused[0]!r} "
        f"with a message of {len(refused[1])} characters"
    )
    deadline = time.monotonic() + 90
    while True:
        if arn not in _listed(logs, group_arn):
            break
        assert time.monotonic() < deadline, "the deleted detector still lists after 90s"
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
