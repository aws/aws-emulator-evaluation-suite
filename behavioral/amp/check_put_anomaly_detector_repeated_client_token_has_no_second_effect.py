"""put-anomaly-detector-repeated-client-token-has-no-second-effect."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-anomaly-detector-repeated-client-token-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["amp"]

_CONFIG = {"randomCutForest": {"query": "avg(up)", "shingleSize": 8, "sampleSize": 256}}
_WORKSPACE_ID = r"ws-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _until(fetch, accept, *, budget_s: float, pause_s: float = 2.0):
    """Fetch until ``accept`` holds and return that value; raise with the last one on timeout."""
    cutoff = time.monotonic() + budget_s
    current = fetch()
    while not accept(current):
        if time.monotonic() > cutoff:
            raise AssertionError(f"condition unmet after {budget_s}s; last value {current!r}")
        time.sleep(pause_s)
        current = fetch()
    return current


def _frozen(fetch, still, *, hold_s: float, pause_s: float = 2.0):
    """Read for ``hold_s`` seconds, failing on the first value ``still`` rejects; return the last."""
    cutoff = time.monotonic() + hold_s
    current = fetch()
    while True:
        assert still(current), f"the stored detector changed during the hold: {current!r}"
        if time.monotonic() > cutoff:
            return current
        time.sleep(pause_s)
        current = fetch()


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        reply = call()
    except ClientError as exc:
        e = exc.response["Error"]
        return e["Code"], e.get("Message")
    raise AssertionError(f"expected the call to be refused; it returned {reply!r}")


def _delete_detector(amp, workspace_id: str, detector_id: str) -> None:
    """Delete the detector and wait until a read no longer finds it, so its workspace can go."""
    try:
        amp.delete_anomaly_detector(workspaceId=workspace_id, anomalyDetectorId=detector_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    cutoff = time.monotonic() + 180
    while True:
        try:
            amp.describe_anomaly_detector(workspaceId=workspace_id, anomalyDetectorId=detector_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > cutoff:
            raise AssertionError("the anomaly detector was still present 180s after its delete")
        time.sleep(2)


def _detectors_with_id(amp, workspace_id: str, detector_id: str) -> list:
    """Every ListAnomalyDetectors entry carrying ``detector_id``, across all pages."""
    matches = []
    pages = amp.get_paginator("list_anomaly_detectors").paginate(workspaceId=workspace_id)
    for page in pages:
        matches.extend(d for d in page["anomalyDetectors"] if d["anomalyDetectorId"] == detector_id)
    return matches


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutAnomalyDetector updates only a detector that exists; repeating an update with the same
    client token and body answers the same id and arn and leaves modifiedAt unchanged, while a
    fresh token updates it again.
    """
    amp = ctx.client("amp")
    workspace_id = amp.create_workspace(
        alias=ctx.unique_name("sim2real-amp-adtok-"), tags={"sim2real": "ad-token"}
    )["workspaceId"]
    ctx.on_cleanup(lambda ws=workspace_id: amp.delete_workspace(workspaceId=ws))
    assert re.fullmatch(_WORKSPACE_ID, workspace_id), (
        f"workspace id is not ws- and a UUID ({len(workspace_id)} chars)"
    )
    _until(
        lambda: amp.describe_workspace(workspaceId=workspace_id)["workspace"]["status"]["statusCode"],
        lambda code: code == "ACTIVE",
        budget_s=180,
    )

    unknown_id = "ad-" + ctx.unique_name("sim2real-absent-")
    refused = _refusal(
        lambda: amp.put_anomaly_detector(
            workspaceId=workspace_id, anomalyDetectorId=unknown_id, configuration=_CONFIG
        )
    )
    assert refused == ("ResourceNotFoundException", "Anomaly detector not found."), (
        f"put on a detector id never created answered {refused!r}"
    )

    created = amp.create_anomaly_detector(
        workspaceId=workspace_id,
        alias=ctx.unique_name("sim2real-ad-tok-"),
        configuration=_CONFIG,
        tags={"sim2real": "ad-token"},
    )
    detector_id = created["anomalyDetectorId"]
    ctx.on_cleanup(lambda ws=workspace_id, ad=detector_id: _delete_detector(amp, ws, ad))
    assert re.fullmatch(r"ad-[0-9A-Za-z][-.0-9A-Z_a-z]*", detector_id) and len(detector_id) <= 64, (
        f"created detector id does not match the model pattern ({len(detector_id)} chars)"
    )
    detector_arn = (
        rf"arn:[^:]+:aps:{re.escape(ctx.region)}:{ctx.account}:"
        rf"anomalydetector/{re.escape(workspace_id)}/{re.escape(detector_id)}"
    )
    assert re.fullmatch(detector_arn, created["arn"]), (
        "the create answered an arn that is not this account's, region's, workspace's and detector's"
    )

    def describe():
        return amp.describe_anomaly_detector(
            workspaceId=workspace_id, anomalyDetectorId=detector_id
        )["anomalyDetector"]

    initial = _until(describe, lambda d: d["status"]["statusCode"] == "ACTIVE", budget_s=240)
    assert initial["evaluationIntervalInSeconds"] != 120, (
        f"a new detector already holds interval {initial['evaluationIntervalInSeconds']!r}"
    )

    body = {
        "workspaceId": workspace_id,
        "anomalyDetectorId": detector_id,
        "configuration": _CONFIG,
        "evaluationIntervalInSeconds": 120,
        "clientToken": str(uuid.uuid4()),
    }
    started = time.monotonic()
    first = amp.put_anomaly_detector(**body)
    assert first["anomalyDetectorId"] == detector_id, (
        f"PutAnomalyDetector answered id {first['anomalyDetectorId']!r}, path id {detector_id!r}"
    )
    assert first["arn"] == created["arn"], "PutAnomalyDetector answered an arn the create did not"

    settled = _until(
        describe,
        lambda d: d["status"]["statusCode"] == "ACTIVE" and d["evaluationIntervalInSeconds"] == 120,
        budget_s=240,
    )
    settle_s = time.monotonic() - started
    assert settled["modifiedAt"] > initial["modifiedAt"], (
        f"the first put left modifiedAt at {settled['modifiedAt']!r}, "
        f"created at {initial['modifiedAt']!r}"
    )

    repeat = amp.put_anomaly_detector(**body)
    for field in ("anomalyDetectorId", "arn"):
        assert repeat[field] == first[field], (
            f"the repeated call answered {field}={repeat[field]!r}, the first {first[field]!r}"
        )
    again = _frozen(
        describe,
        lambda d: d["modifiedAt"] == settled["modifiedAt"] and d["evaluationIntervalInSeconds"] == 120,
        hold_s=min(max(10.0, 2 * settle_s), 120.0),
    )
    assert again["status"]["statusCode"] == "ACTIVE", f"after the hold the status is {again['status']!r}"
    assert again["modifiedAt"] == settled["modifiedAt"], (
        f"the repeated token moved modifiedAt from {settled['modifiedAt']!r} "
        f"to {again['modifiedAt']!r}"
    )
    assert again["createdAt"] == settled["createdAt"], (
        f"createdAt changed from {settled['createdAt']!r} to {again['createdAt']!r}"
    )

    amp.put_anomaly_detector(
        **{**body, "evaluationIntervalInSeconds": 180, "clientToken": str(uuid.uuid4())}
    )
    fresh = _until(
        describe,
        lambda d: d["status"]["statusCode"] == "ACTIVE" and d["evaluationIntervalInSeconds"] == 180,
        budget_s=240,
    )
    assert fresh["modifiedAt"] > settled["modifiedAt"], (
        f"a fresh token left modifiedAt at {fresh['modifiedAt']!r}, "
        f"first put was {settled['modifiedAt']!r}"
    )

    listed = _until(
        lambda: _detectors_with_id(amp, workspace_id, detector_id),
        lambda found: len(found) >= 1,
        budget_s=60,
    )
    assert len(listed) == 1, f"{len(listed)} detectors carry the id after the puts, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
