"""start-run-deleted-run-cache-not-found-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-run-deleted-run-cache-not-found-rejected"
GROUP = "run-caches"
SERVICES = ["omics"]

_MAIN_WDL = """version 1.0

workflow cache_probe {
  output {
    String marker = "cache"
  }
}
"""

# Workflow, run cache and run ids are decimal digit strings of at most 18 characters.
_DIGITS = re.compile(r"[0-9]{1,18}")

_MARK = {"sim2real": "start-run-deleted-run-cache"}


def _answer(call) -> tuple[str, str]:
    """The error code and message ``call`` raised, or ``("ok", "")`` when it returned."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    return "ok", ""


def _tolerating(undo, *missing: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise
    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objects = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if objects:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
    s3.delete_bucket(Bucket=bucket)


def _bound_s(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s``, cut to the runner's remaining time less a 10 s margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _start_when_role_ready(ctx, start, role_arn: str):
    """``start()``, retried while StartRun still refuses the just-created role as invalid."""
    deadline = time.monotonic() + _bound_s(ctx, 90)
    while True:
        try:
            return start()
        except ClientError as exc:
            if (exc.response["Error"]["Message"] != f"IAM role is invalid or inaccessible: {role_arn}"
                    or time.monotonic() >= deadline):
                raise
        time.sleep(2)


def _finish_run(ctx, omics, run_id: str) -> None:
    """Cancel a run, wait for COMPLETED, FAILED or CANCELLED, then delete its metadata."""
    _tolerating(lambda: omics.cancel_run(id=run_id), "ResourceNotFoundException", "ConflictException")()
    deadline = time.monotonic() + _bound_s(ctx, 600)
    while True:
        try:
            current = omics.get_run(id=run_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if current in ("COMPLETED", "FAILED", "CANCELLED"):
            break
        assert time.monotonic() < deadline, f"run {run_id} still {current!r} after cancelling"
        time.sleep(2)
    _tolerating(lambda: omics.delete_run(id=run_id), "ResourceNotFoundException")()


def _archive() -> bytes:
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w") as zf:
        zf.writestr("main.wdl", _MAIN_WDL)
    return blob.getvalue()


def _cache_ids(omics) -> set[str]:
    return {c["id"] for page in omics.get_paginator("list_run_caches").paginate() for c in page["items"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A StartRun naming an ACTIVE run cache is accepted; once the cache is deleted it leaves
    ListRunCaches, reads as not found, and the identical StartRun is refused naming the cache entry.
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-omics-cache-").lower()
    # CreateBucket takes no LocationConstraint in us-east-1, the S3 default Region.
    s3.create_bucket(Bucket=bucket, **({} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}))
    ctx.on_cleanup(_tolerating(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _MARK["sim2real"]}]})

    role = ctx.unique_name("sim2real-omics-cache-role-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": _MARK["sim2real"]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_tolerating(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="cache-and-output", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}, {
            "Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/omics/WorkflowLog:*"}]}))
    ctx.on_cleanup(_tolerating(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="cache-and-output"), "NoSuchEntity"))

    wf = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-cache-wf-"), engine="WDL", definitionZip=_archive(),
        requestId=ctx.unique_name("sim2real-cache-wfreq-"), tags=_MARK,
    )
    workflow_id = wf["id"]
    ctx.on_cleanup(_tolerating(lambda: omics.delete_workflow(id=workflow_id), "ResourceNotFoundException"))
    assert _DIGITS.fullmatch(workflow_id), f"CreateWorkflow returned id {workflow_id!r}"

    cache_uri = f"s3://{bucket}/cache/"
    cache = omics.create_run_cache(
        name=ctx.unique_name("sim2real-omics-cache-"), cacheS3Location=cache_uri,
        cacheBehavior="CACHE_ALWAYS", requestId=ctx.unique_name("sim2real-cachereq-"), tags=_MARK,
    )
    cache_id = cache["id"]
    ctx.on_cleanup(_tolerating(lambda: omics.delete_run_cache(id=cache_id), "ResourceNotFoundException"))
    assert _DIGITS.fullmatch(cache_id), f"CreateRunCache returned id {cache_id!r}"

    deadline = time.monotonic() + 240
    status = omics.get_workflow(id=workflow_id)["status"]
    while status != "ACTIVE":
        assert status != "FAILED", "workflow creation ended FAILED"
        assert time.monotonic() < deadline, f"workflow still {status!r} after 240 s"
        time.sleep(2)
        status = omics.get_workflow(id=workflow_id)["status"]

    deadline = time.monotonic() + 120
    live = omics.get_run_cache(id=cache_id)
    while live["status"] != "ACTIVE":
        assert live["status"] != "FAILED", "run cache creation ended FAILED"
        assert time.monotonic() < deadline, f"run cache still {live['status']!r} after 120 s"
        time.sleep(2)
        live = omics.get_run_cache(id=cache_id)
    assert (live["status"], live["cacheBehavior"]) == ("ACTIVE", "CACHE_ALWAYS"), (
        f"the new run cache read back as {(live.get('status'), live.get('cacheBehavior'))!r}"
    )
    assert cache_id in _cache_ids(omics), "ListRunCaches omits the run cache just created"

    run_name = ctx.unique_name("sim2real-omics-cache-run-")

    def _start():
        return omics.start_run(
            workflowId=workflow_id, cacheId=cache_id, cacheBehavior="CACHE_ALWAYS",
            roleArn=role_arn, storageType="DYNAMIC", outputUri=f"s3://{bucket}/out/",
            name=run_name, requestId=ctx.unique_name("sim2real-cache-runreq-"), tags=_MARK,
        )

    # Control: the identical StartRun is accepted while the run cache is ACTIVE.
    control = _start_when_role_ready(ctx, _start, role_arn)
    control_id = control["id"]
    ctx.on_cleanup(lambda: _finish_run(ctx, omics, control_id))
    assert _DIGITS.fullmatch(control_id), f"StartRun returned id {control_id!r}"
    cached = omics.get_run(id=control_id)
    assert (cached["cacheId"], cached["cacheBehavior"]) == (cache_id, "CACHE_ALWAYS"), (
        f"the accepted run read back with cache {(cached.get('cacheId'), cached.get('cacheBehavior'))!r}"
    )
    _finish_run(ctx, omics, control_id)

    omics.delete_run_cache(id=cache_id)
    deadline = time.monotonic() + 120
    read = _answer(lambda: omics.get_run_cache(id=cache_id))
    while read[0] == "ok":
        assert time.monotonic() < deadline, "the deleted run cache was still readable after 120 s"
        time.sleep(2)
        read = _answer(lambda: omics.get_run_cache(id=cache_id))
    assert read == ("ResourceNotFoundException", f"Run Cache {cache_id} was not found"), (
        f"GetRunCache on the deleted cache answered {read!r}"
    )
    assert cache_id not in _cache_ids(omics), "ListRunCaches still lists the deleted run cache"

    started: list = []
    refused = _answer(lambda: started.append(_start()))
    for accepted in started:
        ctx.on_cleanup(lambda rid=accepted["id"]: _finish_run(ctx, omics, rid))
    assert refused == ("ResourceNotFoundException", f"Run Cache entry (id: {cache_id}) was not found"), (
        f"StartRun naming the deleted run cache answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
