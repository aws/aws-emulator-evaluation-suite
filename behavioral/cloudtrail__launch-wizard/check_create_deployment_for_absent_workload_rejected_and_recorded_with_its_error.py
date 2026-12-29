"""create-deployment-for-absent-workload-rejected-and-recorded-with-its-error."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-for-absent-workload-rejected-and-recorded-with-its-error"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "launch-wizard"]

_HISTORY_BUDGET_S = 1200.0
_ABSENT_WORKLOAD = "Sim2realAuditedWorkload"
_ABSENT_PATTERN = "Sim2realAuditedPattern"
_LOOKUP_REFUSAL = ("ResourceNotFoundException",
                   "The specified workload does not exist or insufficient permissions.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_deployments_named(lw, workload: str, name: str) -> None:
    """Delete any deployment of ``workload`` called ``name``: none exists unless a refusal was skipped."""
    for page in lw.get_paginator("list_deployments").paginate(
        filters=[{"name": "WORKLOAD_NAME", "values": [workload]}],
    ):
        for dep in page["deployments"]:
            if dep["name"] == name:
                _teardown(lambda i=dep["id"]: lw.delete_deployment(deploymentId=i),
                          "ResourceNotFoundException")()


def _events_by_request(ct, event_name: str, since, wanted: set[str]) -> dict:
    """The event-history records of ``event_name`` since ``since`` whose requestID is in ``wanted``."""
    found = {}
    pages = ct.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": event_name}],
        StartTime=since,
    )
    for page in pages:
        for event in page["Events"]:
            record = json.loads(event["CloudTrailEvent"])
            if record.get("requestID") in wanted:
                found[record["requestID"]] = record
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateDeployment for an absent workload is refused ResourceNotFoundException, and CloudTrail
    event history records that request under its own request id with the same error code, beside a
    ListWorkloads read recorded as read-only with no error.

    Reference: https://docs.aws.amazon.com/launchwizard/latest/userguide/logging-using-cloudtrail.html
    """
    lw = ctx.client("launch-wizard")
    ct = ctx.client("cloudtrail")
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    name = "s2r" + "".join(ch for ch in ctx.unique_name("a") if ch.isalnum())[-7:]
    ctx.on_cleanup(lambda: _drop_deployments_named(lw, _ABSENT_WORKLOAD, name))

    read = lw.list_workloads(maxResults=10)
    read_id = read["ResponseMetadata"]["RequestId"]
    assert read["workloads"], f"ListWorkloads returned no workloads: {read!r}"

    try:
        accepted = lw.create_deployment(
            workloadName=_ABSENT_WORKLOAD, deploymentPatternName=_ABSENT_PATTERN, name=name,
            specifications={"KeyPairName": "sim2real-absent-key"}, dryRun=True,
        )
    except ClientError as exc:
        err = exc.response["Error"]
        refused = (err["Code"], err.get("Message"))
        refused_id = exc.response["ResponseMetadata"]["RequestId"]
    else:
        raise AssertionError(f"CreateDeployment for an absent workload was accepted: {accepted!r}")
    assert refused == _LOOKUP_REFUSAL, f"CreateDeployment for an absent workload answered {refused!r}"
    assert refused_id and refused_id != read_id, (
        f"the two calls carried request ids {read_id!r} and {refused_id!r}"
    )

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(30.0, min(_HISTORY_BUDGET_S, left - 90.0))
    created, listed = {}, {}
    pause = 2.0
    while True:
        if refused_id not in created:
            created = _events_by_request(ct, "CreateDeployment", since, {refused_id})
        if read_id not in listed:
            listed = _events_by_request(ct, "ListWorkloads", since, {read_id})
        if refused_id in created and read_id in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history never showed both requests: CreateDeployment found="
                f"{refused_id in created}, ListWorkloads found={read_id in listed}"
            )
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)

    refusal = created[refused_id]
    seen = {k: refusal.get(k) for k in (
        "eventSource", "eventName", "awsRegion", "recipientAccountId", "readOnly", "errorCode")}
    assert seen == {
        "eventSource": "launchwizard.amazonaws.com", "eventName": "CreateDeployment",
        "awsRegion": ctx.region, "recipientAccountId": ctx.account, "readOnly": False,
        "errorCode": _LOOKUP_REFUSAL[0],
    }, f"the refused CreateDeployment was recorded as {seen!r}"
    # The specifications map is a sensitive member, so the record masks its content.
    assert refusal.get("requestParameters") == {
        "workloadName": _ABSENT_WORKLOAD, "deploymentPatternName": _ABSENT_PATTERN, "name": name,
        "dryRun": True, "specifications": "***",
    }, f"the refused CreateDeployment recorded requestParameters {refusal.get('requestParameters')!r}"
    assert refusal.get("responseElements") == {"message": _LOOKUP_REFUSAL[1]}, (
        f"the refused CreateDeployment recorded responseElements {refusal.get('responseElements')!r}"
    )

    reading = listed[read_id]
    seen_read = {k: reading.get(k) for k in (
        "eventSource", "awsRegion", "recipientAccountId", "readOnly", "errorCode", "requestParameters")}
    assert seen_read == {
        "eventSource": "launchwizard.amazonaws.com", "awsRegion": ctx.region,
        "recipientAccountId": ctx.account, "readOnly": True, "errorCode": None,
        "requestParameters": {"maxResults": 10},
    }, f"the ListWorkloads read was recorded as {seen_read!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
