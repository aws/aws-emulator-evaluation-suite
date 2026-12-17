"""put-anomaly-detector-members-read-back-through-describe."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-anomaly-detector-members-read-back-through-describe"
GROUP = "relation"
SERVICES = ["amp"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_WORKSPACE_ID = re.compile(r"ws-" + _UUID)
_DETECTOR_ID = re.compile(r"ad-" + _UUID)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, done, *, budget_s: float = 240.0):
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal value within {budget_s}s; last read {value!r}")
        time.sleep(2)
        value = read()
    return value


def _remove_workspace(amp, workspace_id: str) -> None:
    """Delete the workspace and wait until a read no longer finds it."""
    _teardown(lambda: amp.delete_workspace(workspaceId=workspace_id), "ResourceNotFoundException")()
    deadline = time.monotonic() + 240
    while True:
        try:
            amp.describe_workspace(workspaceId=workspace_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"workspace {workspace_id!r} still readable 240s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After PutAnomalyDetector replaces a detector's settings, DescribeAnomalyDetector returns each
    member the put set (configuration, interval, labels, missing-data action) under the same id.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-adput-"), tags={"sim2real": CHECK}
    )["workspaceId"]
    ctx.on_cleanup(lambda: _remove_workspace(amp, workspace_id))
    assert _WORKSPACE_ID.fullmatch(workspace_id), (
        f"CreateWorkspace answered a {len(workspace_id)}-character id that is not ws-<uuid>"
    )
    _settle(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda s: s == "ACTIVE",
    )

    alias = ctx.unique_name("sim2real-ad-")
    created = amp.create_anomaly_detector(
        workspaceId=workspace_id,
        alias=alias,
        configuration={"randomCutForest": {"query": "avg(up)"}},
        evaluationIntervalInSeconds=120,
        tags={"sim2real": CHECK},
    )
    detector_id = created["anomalyDetectorId"]
    ctx.on_cleanup(_teardown(
        lambda: amp.delete_anomaly_detector(workspaceId=workspace_id, anomalyDetectorId=detector_id),
        "ResourceNotFoundException"))
    assert _DETECTOR_ID.fullmatch(detector_id), (
        f"CreateAnomalyDetector answered a {len(detector_id)}-character id that is not ad-<uuid>"
    )
    detector_arn = re.compile(
        rf"arn:aws[-a-z]*:aps:{re.escape(ctx.region)}:{ctx.account}:anomalydetector/"
        rf"{re.escape(workspace_id)}/{re.escape(detector_id)}"
    )
    assert detector_arn.fullmatch(created["arn"]), (
        "CreateAnomalyDetector answered an ARN not of the form "
        "arn:<partition>:aps:<region>:<account>:anomalydetector/<workspaceId>/<detectorId>"
    )

    def _detector():
        return amp.describe_anomaly_detector(
            workspaceId=workspace_id, anomalyDetectorId=detector_id)["anomalyDetector"]

    _settle(_detector, lambda d: d["status"]["statusCode"] == "ACTIVE")

    configuration = {
        "randomCutForest": {
            "query": "quantile(0.9, up)",
            "shingleSize": 16,
            "sampleSize": 768,
            "ignoreNearExpectedFromAbove": {"amount": 4.0},
            "ignoreNearExpectedFromBelow": {"ratio": 0.5},
        }
    }
    labels = {"owner": "metrics", "severity": "page"}
    put = amp.put_anomaly_detector(
        workspaceId=workspace_id,
        anomalyDetectorId=detector_id,
        configuration=configuration,
        evaluationIntervalInSeconds=900,
        labels=labels,
        missingDataAction={"markAsAnomaly": True},
    )
    assert put["anomalyDetectorId"] == detector_id, (
        f"the put answered id {put['anomalyDetectorId']!r}, not the detector it updated"
    )
    assert put["arn"] == created["arn"], "the put answered an ARN other than the detector's own"

    described = _settle(_detector, lambda d: d["status"]["statusCode"] == "ACTIVE")
    assert described["anomalyDetectorId"] == detector_id, f"describe read id {described['anomalyDetectorId']!r}"
    assert described["alias"] == alias, f"the put changed the alias to {described['alias']!r}"
    assert described["configuration"] == configuration, (
        f"configuration reads {described['configuration']!r}, the put set {configuration!r}"
    )
    assert described["evaluationIntervalInSeconds"] == 900, (
        f"evaluationIntervalInSeconds reads {described['evaluationIntervalInSeconds']!r}, the put set 900"
    )
    assert described["labels"] == labels, f"labels read {described['labels']!r}, the put set {labels!r}"
    assert described["missingDataAction"] == {"markAsAnomaly": True}, (
        f"missingDataAction reads {described['missingDataAction']!r}, the put set markAsAnomaly"
    )

    summaries, kwargs = [], {"workspaceId": workspace_id}
    while True:
        page = amp.list_anomaly_detectors(**kwargs)
        summaries.extend(page["anomalyDetectors"])
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    listed = [d for d in summaries if d["anomalyDetectorId"] == detector_id]
    assert len(listed) == 1, f"the workspace lists {len(listed)} detectors with the put's id"
    assert listed[0]["alias"] == alias, f"the listed detector carries alias {listed[0]['alias']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
