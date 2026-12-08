"""list-batch-filters-by-run-group-and-drops-deleted-batch."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-batch-filters-by-run-group-and-drops-deleted-batch"
GROUP = "state"
SERVICES = ["omics"]

# Outputs only, no task: each run evaluates a constant and needs no container image.
_WDL = """version 1.0

workflow constant_echo {
  input {
    String tag_value = "unset"
  }
  output {
    String echoed = tag_value
  }
}
"""

_WORKFLOW_WAIT_S = 300
_BATCH_WAIT_S = 1200
_RUN_DELETE_WAIT_S = 600
_BATCH_DONE = {"PROCESSED", "FAILED", "CANCELLED", "RUNS_DELETED", "RUNS_DELETE_FAILED"}
_LOG_GROUP = "/aws/omics/WorkflowLog"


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


def _budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _wait_for(ctx, read, ready, cap_s: float, what: str):
    """Poll ``read`` until ``ready(value)``; raise with the last value once the budget is spent."""
    deadline = time.monotonic() + _budget(ctx, cap_s)
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {value!r}")
        time.sleep(2)


def _error(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


def _workflow_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    return buf.getvalue()


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _run_role(ctx, iam, bucket: str) -> str:
    """A role the runs assume: write outputs to the check's bucket and run logs."""
    name = ctx.unique_name("sim2real-omics-lb-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
         "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{_LOG_GROUP}*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="run-grants", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="run-grants"), "NoSuchEntity"))
    return arn


def _run_group(ctx, omics, label: str) -> str:
    name = ctx.unique_name(f"sim2real-omics-lb-{label}-")
    group_id = omics.create_run_group(name=name, requestId=name, maxCpus=8, maxRuns=4,
                                      tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_run_group(id=group_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9]{1,18}", group_id), (
        f"CreateRunGroup answered an id of {len(group_id)} chars that is not 1-18 digits")
    return group_id


def _drop_streams(logs, prefix: str) -> None:
    """Delete the run log streams named ``prefix`` or nested under it, until a read finds none."""
    for _ in range(5):
        try:
            streams = logs.describe_log_streams(logGroupName=_LOG_GROUP,
                                                logStreamNamePrefix=prefix)["logStreams"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        names = [s["logStreamName"] for s in streams
                 if s["logStreamName"] == prefix or s["logStreamName"].startswith(prefix + "/")]
        if not names:
            return
        for name in names:
            _teardown(lambda n=name: logs.delete_log_stream(logGroupName=_LOG_GROUP,
                                                            logStreamName=n),
                      "ResourceNotFoundException")()
        time.sleep(2)
    raise AssertionError(f"run log streams under {prefix} kept reappearing")


def _batch_runs(omics, batch_id: str) -> list:
    pages = omics.get_paginator("list_runs_in_batch").paginate(batchId=batch_id)
    return [r for page in pages for r in page.get("runs", [])]


def _retire(ctx, omics, logs, batch_id: str, run_ids: set) -> None:
    """Stop the batch if live, delete its runs, then the batch, then the logs its runs wrote."""
    try:
        status = omics.get_batch(batchId=batch_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        status = None
    if status is not None:
        if status not in _BATCH_DONE and status != "STOPPING":
            omics.cancel_run_batch(batchId=batch_id)
        status = _wait_for(ctx, lambda: omics.get_batch(batchId=batch_id)["status"],
                           lambda s: s in _BATCH_DONE, _BATCH_WAIT_S, f"batch {batch_id} settling")
        run_ids.update(r["runId"] for r in _batch_runs(omics, batch_id) if r.get("runId"))
        if status in ("PROCESSED", "CANCELLED", "FAILED"):
            omics.delete_run_batch(batchId=batch_id)
            _wait_for(ctx, lambda: omics.get_batch(batchId=batch_id)["status"],
                      lambda s: s in ("RUNS_DELETED", "RUNS_DELETE_FAILED"), _RUN_DELETE_WAIT_S,
                      f"runs of batch {batch_id} being deleted")
        _teardown(lambda: omics.delete_batch(batchId=batch_id), "ResourceNotFoundException")()
    _drop_streams(logs, f"runBatch/{batch_id}")
    for run_id in sorted(run_ids):
        _drop_streams(logs, f"run/{run_id}")
        _drop_streams(logs, f"manifest/run/{run_id}")


def _start_batch(omics, name: str, settings: dict, members: list):
    """StartRunBatch, retried a bounded number of times while the new role is not yet usable."""
    for attempt in range(8):
        try:
            return omics.start_run_batch(
                batchName=name, requestId=name, tags={"sim2real": CHECK},
                defaultRunSetting=settings, batchRunSettings={"inlineSettings": members})
        except ClientError as exc:
            err = exc.response["Error"]
            waiting = err["Code"] == "ThrottlingException" or (
                err["Code"] == "ValidationException"
                and (settings["roleArn"] in err.get("Message", "")
                     or "Logs" in err.get("Message", "")))
            if attempt == 7 or not waiting:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    raise AssertionError("unreachable")


def _listed(omics, **query) -> dict:
    pages = omics.get_paginator("list_batch").paginate(**query)
    return {b["id"]: b for page in pages for b in page.get("items", [])}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListBatch filtered by a run group lists only the batch started in it, with its workflow and
    run count; a second empty run group lists nothing, and once deleted the batch leaves the list.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/workflows-batch.html
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-omics-lb-")[:63].lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _run_role(ctx, iam, bucket)

    workflow_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-lb-wf-"), engine="WDL",
        definitionZip=_workflow_zip(), requestId=ctx.unique_name("sim2real-omics-lb-wfr-"),
        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_workflow(id=workflow_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"[0-9]{1,18}", workflow_id), (
        f"CreateWorkflow answered an id of {len(workflow_id)} chars that is not 1-18 digits")
    wf = _wait_for(ctx, lambda: omics.get_workflow(id=workflow_id)["status"],
                   lambda s: s not in ("CREATING", "UPDATING"), _WORKFLOW_WAIT_S,
                   f"workflow {workflow_id} settling")
    assert wf == "ACTIVE", f"the workflow settled in {wf!r}, not ACTIVE"

    used_group = _run_group(ctx, omics, "used")
    idle_group = _run_group(ctx, omics, "idle")

    batch_name = ctx.unique_name("sim2real-omics-lb-")[:60]
    started = _start_batch(
        omics, batch_name,
        {"workflowId": workflow_id, "roleArn": role_arn, "runGroupId": used_group,
         "outputUri": f"s3://{bucket}/runs/", "storageType": "DYNAMIC",
         "runTags": {"sim2real": CHECK}},
        [{"runSettingId": "first", "parameters": {"tag_value": "one"}},
         {"runSettingId": "second", "parameters": {"tag_value": "two"}}])
    batch_id = started["id"]
    run_ids: set = set()
    ctx.on_cleanup(lambda: _retire(ctx, omics, logs, batch_id, run_ids))
    assert re.fullmatch(r"[0-9]{1,18}", batch_id), (
        f"StartRunBatch answered a batch id of {len(batch_id)} chars that is not 1-18 digits")
    assert started["arn"] == f"arn:aws:omics:{ctx.region}:{ctx.account}:runBatch/{batch_id}", (
        "StartRunBatch answered an ARN that is not this Region's and account's runBatch/<id>")

    batch = _wait_for(ctx, lambda: omics.get_batch(batchId=batch_id),
                      lambda b: b["status"] in _BATCH_DONE, _BATCH_WAIT_S,
                      f"batch {batch_id} finishing")
    assert batch["status"] == "PROCESSED", (
        f"the batch ended {batch['status']!r}: {batch.get('failureReason')!r}")

    in_group = _listed(omics, runGroupId=used_group)
    assert set(in_group) == {batch_id}, (
        f"ListBatch for the batch's run group lists {sorted(in_group)!r}, not only {batch_id}")
    item = in_group[batch_id]
    assert item["name"] == batch_name, f"the listed batch is named {item.get('name')!r}"
    assert item["workflowId"] == workflow_id, f"the listed batch names workflow {item.get('workflowId')!r}"
    assert item["totalRuns"] == 2, f"the listed batch counts {item.get('totalRuns')!r} runs, not 2"
    assert item["status"] == "PROCESSED", f"the listed batch reads {item.get('status')!r}"

    idle = _listed(omics, runGroupId=idle_group)
    assert idle == {}, f"ListBatch for a run group that ran nothing lists {sorted(idle)!r}"
    by_name = _listed(omics, name=batch_name)
    assert set(by_name) == {batch_id}, f"ListBatch by name lists {sorted(by_name)!r}"
    processed = _listed(omics, status="PROCESSED", maxItems=100)
    assert batch_id in processed, "ListBatch status=PROCESSED does not list the processed batch"
    other_name = _listed(omics, name=ctx.unique_name("sim2real-omics-lb-none-")[:60])
    assert other_name == {}, f"ListBatch by a name no batch has lists {sorted(other_name)!r}"
    failed = _listed(omics, status="FAILED", maxItems=100)
    assert batch_id not in failed, "ListBatch status=FAILED lists the processed batch"

    run_ids.update(r["runId"] for r in _batch_runs(omics, batch_id) if r.get("runId"))
    omics.delete_run_batch(batchId=batch_id)
    gone = _wait_for(ctx, lambda: omics.get_batch(batchId=batch_id)["status"],
                     lambda s: s in ("RUNS_DELETED", "RUNS_DELETE_FAILED"), _RUN_DELETE_WAIT_S,
                     f"runs of batch {batch_id} being deleted")
    assert gone == "RUNS_DELETED", f"deleting the batch's runs ended {gone!r}"
    omics.delete_batch(batchId=batch_id)

    after = _wait_for(ctx, lambda: _listed(omics, runGroupId=used_group),
                      lambda found: batch_id not in found, 120,
                      "ListBatch dropping the deleted batch")
    assert after == {}, f"the run group still lists {sorted(after)!r} after its batch was deleted"
    code, message = _error(lambda: omics.get_batch(batchId=batch_id))
    assert code == "ResourceNotFoundException", f"GetBatch on the deleted batch answered {code!r}"
    assert message.startswith("Batch ") and message.endswith(" not found"), (
        f"GetBatch on the deleted batch answered a message of {len(message)} chars "
        "outside the template 'Batch <id> not found'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
