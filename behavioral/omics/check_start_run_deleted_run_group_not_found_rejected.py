"""start-run-deleted-run-group-not-found-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-run-deleted-run-group-not-found-rejected"
GROUP = "run-groups"
SERVICES = ["omics"]

_DEFINITION = """version 1.0

workflow group_probe {
  output {
    String marker = "group"
  }
}
"""

# Workflow, run group and run ids are decimal digit strings of at most 18 characters.
_NUMERIC_ID = re.compile(r"[0-9]{1,18}")
_RUN_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED")

_TAG = {"sim2real": "start-run-deleted-run-group"}


def _refusal(ctx, omics, call):
    """``(code, message)`` of the refused StartRun; an accepted run is cancelled, then reported."""
    try:
        started = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda rid=started["id"]: _retire_run(ctx, omics, rid))
    raise AssertionError(f"StartRun was accepted instead of refused: run status {started.get('status')!r}")


def _wait_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s``, cut to the runner's remaining time less a 10 s margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _cancel_run(omics, run_id: str) -> None:
    try:
        omics.cancel_run(id=run_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise


def _retire_run(ctx, omics, run_id: str) -> None:
    """Cancel a run, wait until it is terminal, then delete its metadata."""
    _cancel_run(omics, run_id)
    deadline = time.monotonic() + _wait_s(ctx, 600)
    while True:
        try:
            status = omics.get_run(id=run_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _RUN_TERMINAL:
            break
        assert time.monotonic() < deadline, f"run {run_id} still {status!r} after cancelling"
        time.sleep(2)
    try:
        omics.delete_run(id=run_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _once_role_visible(ctx, call, role_arn: str):
    """``call()``, retried while StartRun still refuses the just-created role as invalid."""
    deadline = time.monotonic() + _wait_s(ctx, 90)
    while True:
        try:
            return call()
        except ClientError as exc:
            pending = exc.response["Error"]["Message"] == f"IAM role is invalid or inaccessible: {role_arn}"
            if not pending or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _zip_definition() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _DEFINITION)
    return buf.getvalue()


def _drop_workflow(omics, workflow_id: str) -> None:
    try:
        omics.delete_workflow(id=workflow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_run_group(omics, group_id: str) -> None:
    try:
        omics.delete_run_group(id=group_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _service_role(ctx, bucket: str) -> str:
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-omics-rg-role-")
    policy = "run-output-access"
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, role, policy))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/omics/WorkflowLog:*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(access))
    return arn


def _active_workflow(ctx, omics) -> str:
    created = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-rg-wf-"), engine="WDL",
        definitionZip=_zip_definition(), requestId=ctx.unique_name("sim2real-wfreq-"), tags=_TAG,
    )
    workflow_id = created["id"]
    ctx.on_cleanup(lambda: _drop_workflow(omics, workflow_id))
    assert _NUMERIC_ID.fullmatch(workflow_id), f"CreateWorkflow returned id {workflow_id!r}"
    deadline = time.monotonic() + 240
    status = created.get("status")
    while status != "ACTIVE":
        assert status != "FAILED", f"workflow creation ended FAILED: {created!r}"
        assert time.monotonic() < deadline, f"workflow still {status!r} after 240 s"
        time.sleep(2)
        status = omics.get_workflow(id=workflow_id)["status"]
    return workflow_id


def _until_group_gone(omics, group_id: str) -> tuple[str, str]:
    deadline = time.monotonic() + 120
    while True:
        try:
            omics.get_run_group(id=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
            raise
        assert time.monotonic() < deadline, "the deleted run group was still readable after 120 s"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A StartRun that places a run in a live run group is accepted; once the group is deleted it
    reads as not found, refuses an update, and the identical StartRun is refused with
    ResourceNotFoundException naming the group.
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-omics-rg-out-").lower()
    # CreateBucket takes no LocationConstraint in us-east-1, the S3 default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]})

    role_arn = _service_role(ctx, bucket)
    workflow_id = _active_workflow(ctx, omics)

    group_name = ctx.unique_name("sim2real-omics-rg-")
    group_id = omics.create_run_group(
        name=group_name, maxRuns=1, maxCpus=4, requestId=ctx.unique_name("sim2real-rgreq-"), tags=_TAG,
    )["id"]
    ctx.on_cleanup(lambda: _drop_run_group(omics, group_id))
    assert _NUMERIC_ID.fullmatch(group_id), f"CreateRunGroup returned id {group_id!r}"

    live = omics.get_run_group(id=group_id)
    assert (live["name"], live["maxRuns"], live["maxCpus"]) == (group_name, 1, 4), (
        f"the new run group read back as {(live.get('name'), live.get('maxRuns'), live.get('maxCpus'))!r}"
    )

    run_name = ctx.unique_name("sim2real-omics-rg-run-")

    def start_in_group():
        return omics.start_run(
            workflowId=workflow_id, runGroupId=group_id, roleArn=role_arn, storageType="DYNAMIC",
            outputUri=f"s3://{bucket}/out/", name=run_name, requestId=ctx.unique_name("sim2real-runreq-"),
            tags=_TAG,
        )

    # Control: the identical StartRun is accepted while the run group exists, once the new
    # service role has propagated to IAM.
    accepted = _once_role_visible(ctx, start_in_group, role_arn)
    run_id = accepted["id"]
    ctx.on_cleanup(lambda: _retire_run(ctx, omics, run_id))
    assert _NUMERIC_ID.fullmatch(run_id), f"StartRun returned id {run_id!r}"
    placed = omics.get_run(id=run_id)
    assert (placed["runGroupId"], placed["workflowId"]) == (group_id, workflow_id), (
        f"the accepted run read back in group {placed.get('runGroupId')!r}, workflow {placed.get('workflowId')!r}"
    )
    _retire_run(ctx, omics, run_id)

    omics.delete_run_group(id=group_id)
    gone = _until_group_gone(omics, group_id)
    assert gone == ("ResourceNotFoundException", f"Run group {group_id} not found"), (
        f"GetRunGroup on the deleted group answered {gone!r}"
    )

    try:
        omics.update_run_group(id=group_id, maxRuns=2)
        updated = ("accepted", "")
    except ClientError as exc:
        updated = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert updated == ("ResourceNotFoundException", f"Run group {group_id} not found"), (
        f"UpdateRunGroup on the deleted group answered {updated!r}"
    )

    refused = _refusal(ctx, omics, start_in_group)
    assert refused == ("ResourceNotFoundException", f"Run group {group_id} not found"), (
        f"StartRun into the deleted run group answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
