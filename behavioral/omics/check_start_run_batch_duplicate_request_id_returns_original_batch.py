"""start-run-batch-duplicate-request-id-returns-original-batch."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-run-batch-duplicate-request-id-returns-original-batch"
GROUP = "state"
SERVICES = ["omics"]

# A workflow with no task calls: a run evaluates its outputs and needs no container image.
_WDL = """version 1.0

workflow no_task_batch {
  output {
    String label = "batch-member"
  }
}
"""

_WORKFLOW_WAIT_S = 240.0
_BATCH_WAIT_S = 900.0
_RUNS_DELETE_WAIT_S = 600.0
_TERMINAL = {"PROCESSED", "FAILED", "CANCELLED", "RUNS_DELETE_FAILED", "RUNS_DELETED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _poll(ctx, read, done, cap_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the wait runs out."""
    deadline = time.monotonic() + _wait_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ended")
        time.sleep(2)


def _definition_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    return buf.getvalue()


def _service_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-omics-batch-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "omics.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/omics/WorkflowLog*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="run-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-access"), "NoSuchEntity"))
    return arn


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _reap_log_streams(logs, stream: str, *, reads: int = 3, budget_s: float = 30.0) -> None:
    """Delete the run log stream ``stream`` and those nested under ``stream/`` until consecutive
    reads find none."""
    group = "/aws/omics/WorkflowLog"
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        try:
            found = logs.describe_log_streams(
                logGroupName=group, logStreamNamePrefix=stream)["logStreams"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            found = []
        names = [s["logStreamName"] for s in found if s["logStreamName"] == stream
                 or s["logStreamName"].startswith(f"{stream}/")]
        if names:
            absent = 0
            for name in names:
                try:
                    logs.delete_log_stream(logGroupName=group, logStreamName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log streams under {stream} still present after {budget_s}s")
            time.sleep(2)


def _reap_batch_logs(logs, batch_id: str, run_ids: list) -> None:
    """Delete the streams the batch and each of its runs wrote to the run log group."""
    _reap_log_streams(logs, f"runBatch/{batch_id}")
    for run_id in run_ids:
        _reap_log_streams(logs, f"run/{run_id}")
        _reap_log_streams(logs, f"manifest/run/{run_id}")


def _batch_status(omics, batch_id: str) -> str:
    return omics.get_batch(batchId=batch_id)["status"]


def _retire_batch(ctx, omics, batch_id: str, run_ids: list) -> None:
    """Cancel if still live, note its run ids, delete its runs once terminal, then delete the
    batch itself."""
    try:
        status = _batch_status(omics, batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _TERMINAL and status != "STOPPING":
        omics.cancel_run_batch(batchId=batch_id)
    status = _poll(ctx, lambda: _batch_status(omics, batch_id), lambda s: s in _TERMINAL,
                   _BATCH_WAIT_S, f"batch {batch_id} reaching a terminal state")
    pages = omics.get_paginator("list_runs_in_batch").paginate(batchId=batch_id)
    run_ids.extend(r["runId"] for page in pages for r in page["runs"] if r.get("runId"))
    if status in ("PROCESSED", "CANCELLED"):
        omics.delete_run_batch(batchId=batch_id)
        _poll(ctx, lambda: _batch_status(omics, batch_id),
              lambda s: s in ("RUNS_DELETED", "RUNS_DELETE_FAILED"),
              _RUNS_DELETE_WAIT_S, f"runs of batch {batch_id} being deleted")
    omics.delete_batch(batchId=batch_id)


def _start_batch(omics, workflow_id: str, role_arn: str, bucket: str, batch_name: str):
    """StartRunBatch, retried a bounded number of times only while the new role or its log
    access is not yet in effect, or the operation's request rate throttles."""
    not_ready = {f"IAM role is invalid or inaccessible: {role_arn}",
                 "CloudWatch Logs access denied"}
    for attempt in range(8):
        try:
            return omics.start_run_batch(
                batchName=batch_name,
                requestId=batch_name,
                tags={"sim2real": CHECK},
                defaultRunSetting={
                    "workflowId": workflow_id,
                    "roleArn": role_arn,
                    "outputUri": f"s3://{bucket}/out/",
                    "storageType": "DYNAMIC",
                    "runTags": {"sim2real": CHECK},
                },
                batchRunSettings={"inlineSettings": [
                    {"runSettingId": "member-a", "name": f"{batch_name}-a"},
                ]},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] == "ThrottlingException" or (
                err["Code"] == "ValidationException" and err.get("Message") in not_ready)
            if not retryable or attempt == 7:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _listed_ids(omics, name: str) -> set:
    pages = omics.get_paginator("list_batch").paginate(name=name)
    return {b["id"] for page in pages for b in page["items"]}


def _member_setting_ids(omics, batch_id: str) -> list:
    pages = omics.get_paginator("list_runs_in_batch").paginate(batchId=batch_id)
    return sorted(r.get("runSettingId", "") for page in pages for r in page["runs"])


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A StartRunBatch replay with the same requestId and different settings answers with the
    original batch's id and ARN; the batch keeps the first call's name and output location, and
    its runs are the replay's inline run settings, not the first call's.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/workflows-batch.html
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-omics-idem-")[:63].lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_arn = _service_role(ctx, iam, bucket)

    workflow_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-idem-wf-"),
        engine="WDL",
        definitionZip=_definition_zip(),
        requestId=ctx.unique_name("sim2real-omics-idem-wfreq-"),
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_workflow(id=workflow_id),
                             "ResourceNotFoundException"))
    wf_status = _poll(ctx, lambda: omics.get_workflow(id=workflow_id)["status"],
                      lambda s: s in ("ACTIVE", "FAILED"), _WORKFLOW_WAIT_S,
                      f"workflow {workflow_id} settling")
    assert wf_status == "ACTIVE", f"workflow {workflow_id} settled in {wf_status!r}, not ACTIVE"

    batch_name = ctx.unique_name("sim2real-omics-idem-")[:60]
    replay_name = f"{batch_name}-two"
    first = _start_batch(omics, workflow_id, role_arn, bucket, batch_name)
    batch_id = first["id"]
    run_ids: list = []
    ctx.on_cleanup(lambda: _reap_batch_logs(logs, batch_id, run_ids))
    ctx.on_cleanup(lambda: _retire_batch(ctx, omics, batch_id, run_ids))
    assert re.fullmatch(r"[0-9]{1,18}", batch_id), (
        f"StartRunBatch answered a batch id of {len(batch_id)} chars that is not 1-18 digits")
    assert first["arn"] == f"arn:aws:omics:{ctx.region}:{ctx.account}:runBatch/{batch_id}", (
        "StartRunBatch answered an ARN that is not this Region's and account's runBatch/<id>")

    replay = omics.start_run_batch(
        batchName=replay_name,
        requestId=batch_name,
        tags={"sim2real": CHECK},
        defaultRunSetting={
            "workflowId": workflow_id,
            "roleArn": role_arn,
            "outputUri": f"s3://{bucket}/second/",
            "storageType": "DYNAMIC",
        },
        batchRunSettings={"inlineSettings": [{"runSettingId": "member-b"}]},
    )
    if replay["id"] != batch_id:
        other_runs: list = []
        ctx.on_cleanup(lambda other=replay["id"]: _reap_batch_logs(logs, other, other_runs))
        ctx.on_cleanup(lambda other=replay["id"]: _retire_batch(ctx, omics, other, other_runs))
    assert replay["id"] == batch_id, (
        f"the replay minted batch {replay['id']!r} instead of answering with {batch_id!r}")
    assert replay["arn"] == first["arn"], (
        f"the replay answered ARN {replay['arn']!r}, the first call {first['arn']!r}")

    stored = omics.get_batch(batchId=batch_id)
    assert stored["name"] == batch_name, (
        f"the batch reads back named {stored.get('name')!r}, not the first call's {batch_name!r}")
    assert stored["defaultRunSetting"]["outputUri"] == f"s3://{bucket}/out/", (
        f"the stored outputUri is {stored['defaultRunSetting'].get('outputUri')!r}")

    listed = _poll(ctx, lambda: _listed_ids(omics, batch_name), lambda ids: batch_id in ids,
                   _BATCH_WAIT_S, f"ListBatch name={batch_name!r} listing {batch_id}")
    assert listed == {batch_id}, f"ListBatch for the first name listed {sorted(listed)!r}"
    assert _listed_ids(omics, replay_name) == set(), (
        f"ListBatch for the replay's name {replay_name!r} lists a batch")

    members = _poll(ctx, lambda: _member_setting_ids(omics, batch_id), bool, _BATCH_WAIT_S,
                    f"batch {batch_id} listing its runs")
    assert members == ["member-b"], (
        f"the batch lists run settings {members!r}, not the replay's member-b alone")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
