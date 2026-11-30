"""start-run-batch-deleted-workflow-not-found-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-run-batch-deleted-workflow-not-found-rejected"
GROUP = "run-batches"
SERVICES = ["omics"]

_WDL = """version 1.0

workflow batch_probe {
  input {
    String sample = "none"
  }
  output {
    String echoed = sample
  }
}
"""

# Workflow, batch and run ids are decimal digit strings of at most 18 characters.
_ID_SHAPE = re.compile(r"[0-9]{1,18}")
_BATCH_SETTLED = ("CANCELLED", "FAILED", "PROCESSED", "RUNS_DELETE_FAILED", "RUNS_DELETED")

_LABEL = {"sim2real": "start-run-batch-deleted-workflow"}


def _gone_ok(fn, *codes: str):
    """Run a delete; only the resource's own not-found ``codes`` count as already gone."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return undo


def _limit_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s``, cut to the runner's remaining time less a 10 s margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _batch_terminal(ctx, omics, batch_id: str) -> None:
    """Cancel an accepted batch once it can be cancelled, wait until it and each of its runs is
    terminal, then delete the runs and the batch metadata."""
    deadline = time.monotonic() + _limit_s(ctx, 900)
    cancelled = False
    while True:
        try:
            status = omics.get_batch(batchId=batch_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _BATCH_SETTLED:
            break
        if not cancelled and status in ("PENDING", "SUBMITTING", "INPROGRESS"):
            try:
                omics.cancel_run_batch(batchId=batch_id)
                cancelled = True
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ConflictException":
                    raise
        assert time.monotonic() < deadline, f"batch {batch_id} still {status!r} after cancelling"
        time.sleep(2)
    run_ids = [r["runId"] for page in omics.get_paginator("list_runs_in_batch").paginate(batchId=batch_id)
               for r in page["runs"] if r.get("runId")]
    for run_id in run_ids:
        while True:
            try:
                run_status = omics.get_run(id=run_id)["status"]
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    break
                raise
            if run_status in ("COMPLETED", "FAILED", "CANCELLED"):
                _gone_ok(lambda rid=run_id: omics.delete_run(id=rid), "ResourceNotFoundException")()
                break
            assert time.monotonic() < deadline, f"batch run {run_id} still {run_status!r} after cancelling"
            time.sleep(2)
    _gone_ok(lambda: omics.delete_batch(batchId=batch_id), "ResourceNotFoundException")()


def _when_role_usable(ctx, submit, role_arn: str):
    """``submit()``, retried while StartRunBatch still refuses the just-created role as invalid."""
    deadline = time.monotonic() + _limit_s(ctx, 90)
    while True:
        try:
            return submit()
        except ClientError as exc:
            if (exc.response["Error"]["Message"] != f"IAM role is invalid or inaccessible: {role_arn}"
                    or time.monotonic() >= deadline):
                raise
        time.sleep(2)


def _refused(ctx, omics, submit):
    """``(code, message)`` StartRunBatch answered; an accepted batch is torn down, then reported."""
    try:
        accepted = submit()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda bid=accepted["id"]: _batch_terminal(ctx, omics, bid))
    raise AssertionError(f"StartRunBatch accepted the batch: status {accepted.get('status')!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _definition() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w") as archive:
        archive.writestr("main.wdl", _WDL)
    return raw.getvalue()


def _read_workflow(omics, workflow_id: str) -> tuple[str, str]:
    try:
        return "found", omics.get_workflow(id=workflow_id)["status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartRunBatch naming an ACTIVE workflow is accepted; once that workflow is deleted the
    identical StartRunBatch is refused synchronously with ResourceNotFoundException naming it.
    """
    omics = ctx.client("omics")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-omics-batch-").lower()
    # CreateBucket takes no LocationConstraint in us-east-1, the S3 default Region.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_gone_ok(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _LABEL["sim2real"]}]})

    role_name = ctx.unique_name("sim2real-omics-batch-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "omics.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real", "Value": _LABEL["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="batch-output",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"],
                 "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
                {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                 "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/omics/WorkflowLog:*"},
            ],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="batch-output"), "NoSuchEntity"))

    made = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-batch-wf-"), engine="WDL", definitionZip=_definition(),
        requestId=ctx.unique_name("sim2real-batch-wfreq-"), tags=_LABEL,
    )
    workflow_id = made["id"]
    ctx.on_cleanup(_gone_ok(lambda: omics.delete_workflow(id=workflow_id), "ResourceNotFoundException"))
    assert _ID_SHAPE.fullmatch(workflow_id), f"CreateWorkflow returned id {workflow_id!r}"

    deadline = time.monotonic() + 240
    state = _read_workflow(omics, workflow_id)
    while state != ("found", "ACTIVE"):
        assert state[0] == "found" and state[1] != "FAILED", f"workflow creation answered {state!r}"
        assert time.monotonic() < deadline, f"workflow still {state[1]!r} after 240 s"
        time.sleep(2)
        state = _read_workflow(omics, workflow_id)

    batch_name = ctx.unique_name("sim2real-omics-batch-")

    def submit():
        return omics.start_run_batch(
            batchName=batch_name,
            requestId=ctx.unique_name("sim2real-batchreq-"),
            tags=_LABEL,
            defaultRunSetting={
                "workflowId": workflow_id, "roleArn": role_arn, "storageType": "DYNAMIC",
                "outputUri": f"s3://{bucket}/out/", "runTags": _LABEL,
            },
            batchRunSettings={"inlineSettings": [
                {"runSettingId": "sample-a", "parameters": {"sample": "a"}},
                {"runSettingId": "sample-b", "parameters": {"sample": "b"}},
            ]},
        )

    # Control: the identical StartRunBatch is accepted while the workflow is ACTIVE.
    control_id = _when_role_usable(ctx, submit, role_arn)["id"]
    ctx.on_cleanup(lambda: _batch_terminal(ctx, omics, control_id))
    assert _ID_SHAPE.fullmatch(control_id), f"StartRunBatch returned id {control_id!r}"
    batch = omics.get_batch(batchId=control_id)
    assert (batch["name"], batch["defaultRunSetting"]["workflowId"]) == (batch_name, workflow_id), (
        f"the accepted batch read back as {(batch.get('name'), batch.get('defaultRunSetting'))!r}"
    )
    _batch_terminal(ctx, omics, control_id)

    omics.delete_workflow(id=workflow_id)
    deadline = time.monotonic() + 120
    state = _read_workflow(omics, workflow_id)
    while state[0] == "found":
        assert time.monotonic() < deadline, f"the deleted workflow still reads {state!r} after 120 s"
        time.sleep(2)
        state = _read_workflow(omics, workflow_id)
    assert state == ("ResourceNotFoundException", f"Workflow {workflow_id} not found"), (
        f"GetWorkflow on the deleted workflow answered {state!r}"
    )

    answer = _refused(ctx, omics, submit)
    assert answer == ("ResourceNotFoundException", f"Workflow {workflow_id} not found"), (
        f"StartRunBatch naming the deleted workflow answered {answer!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
