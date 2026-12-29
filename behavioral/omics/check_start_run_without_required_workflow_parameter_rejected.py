"""start-run-without-required-workflow-parameter-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-run-without-required-workflow-parameter-rejected"
GROUP = "start-run"
SERVICES = ["omics"]

_WORKFLOW_WAIT_S = 300.0
_RUN_WAIT_S = 900.0
_LOG_GROUP = "/aws/omics/WorkflowLog"
_TERMINAL = ("COMPLETED", "FAILED", "CANCELLED", "DELETED")

# sample_id has no default, so the workflow's parameter template marks it required;
# read_group has one, so it is optional.
_MAIN_WDL = """version 1.0

workflow name_sample {
  input {
    String sample_id
    String read_group = "rg0"
  }
  output {
    String named = sample_id + ":" + read_group
  }
}
"""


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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("main.wdl", _MAIN_WDL)
    return buf.getvalue()


def _poll(ctx, read, ready, cap_s: float, what: str):
    """Call ``read`` until ``ready(value)``; past the capped deadline raise naming ``what``."""
    left = ctx.time_left()
    left = cap_s if left is None else left
    deadline = time.monotonic() + max(15.0, min(cap_s, left - 60))
    value = read()
    while not ready(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} when the wait ran out")
        time.sleep(2)
        value = read()
    return value


def _status_of(omics, run_id: str):
    """GetRun's status for the run, None once it is not found."""
    try:
        return omics.get_run(id=run_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_run(ctx, omics, run_id: str) -> None:
    """Cancel the run unless it already ended, wait for its terminal state, delete it and wait
    until it is gone."""
    status = _status_of(omics, run_id)
    if status is None:
        return
    if status not in _TERMINAL:
        _teardown(lambda: omics.cancel_run(id=run_id), "ResourceNotFoundException")()
        status = _poll(ctx, lambda: _status_of(omics, run_id),
                       lambda st: st is None or st in _TERMINAL, 300.0, f"run {run_id} after cancel")
    if status not in (None, "DELETED"):
        _teardown(lambda: omics.delete_run(id=run_id), "ResourceNotFoundException")()
    _poll(ctx, lambda: _status_of(omics, run_id), lambda st: st in (None, "DELETED"), 300.0,
          f"run {run_id} after delete")


def _drain_bucket(s3, bucket: str) -> None:
    """Delete every object the run wrote, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objects:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objects}).get("Errors")
            if failed:
                raise AssertionError(f"{len(failed)} object(s) not deleted: {failed[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _streams_of_runs(logs, run_ids: list) -> list:
    """Log streams of these runs in the workflow log group, rooted at run/<id> or
    manifest/run/<id> on a whole id."""
    names = []
    for run_id in run_ids:
        for root in (f"run/{run_id}", f"manifest/run/{run_id}"):
            try:
                for page in logs.get_paginator("describe_log_streams").paginate(
                        logGroupName=_LOG_GROUP, logStreamNamePrefix=root):
                    names += [st["logStreamName"] for st in page["logStreams"]
                              if st["logStreamName"] == root
                              or st["logStreamName"].startswith(root + "/")]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    return names


def _remove_run_streams(logs, run_ids: list) -> None:
    for name in _streams_of_runs(logs, run_ids):
        _teardown(lambda n=name: logs.delete_log_stream(logGroupName=_LOG_GROUP, logStreamName=n),
                  "ResourceNotFoundException")()
    remaining = _streams_of_runs(logs, run_ids)
    if remaining:
        raise AssertionError(f"{len(remaining)} run log stream(s) still listed: {remaining!r}")


def _start_refusal(ctx, omics, request: dict) -> tuple[str, str]:
    """(code, message) of the StartRun refusal; an accepted run is cleaned up and raises."""
    for attempt in range(7):
        try:
            accepted = omics.start_run(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            not_ready = err["Code"] == "ValidationException" and request["roleArn"] in err["Message"]
            if (not_ready or err["Code"] == "ThrottlingException") and attempt < 6:
                time.sleep(min(2 ** (attempt + 1), 20))
                continue
            return err["Code"], err["Message"]
        ctx.on_cleanup(lambda rid=accepted["id"]: _remove_run(ctx, omics, rid))
        raise AssertionError(f"StartRun started a run it should refuse: {accepted!r}")
    raise AssertionError("StartRun retries ended without an answer")


def _start(ctx, omics, request: dict, run_ids: list) -> dict:
    """StartRun that must be accepted; its removal is registered before any assertion."""
    for attempt in range(7):
        try:
            started = omics.start_run(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            not_ready = err["Code"] == "ValidationException" and (
                request["roleArn"] in err["Message"] or err["Message"] == "CloudWatch Logs access denied")
            if (not_ready or err["Code"] == "ThrottlingException") and attempt < 6:
                time.sleep(min(2 ** (attempt + 1), 20))
                continue
            raise
        run_ids.append(started["id"])
        ctx.on_cleanup(lambda rid=started["id"]: _remove_run(ctx, omics, rid))
        return started
    raise AssertionError("StartRun retries ended without an answer")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartRun leaving out a required workflow input is refused with ValidationException naming
    it, with or without the optional input; giving only the required input runs to COMPLETED
    with the optional one defaulted."""
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-omics-reqparam-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _drain_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-omics-reqparam-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    write_out = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:PutObject", "s3:GetObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{_LOG_GROUP}:*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="write-out", PolicyDocument=json.dumps(write_out))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="write-out"),
                             "NoSuchEntity"))

    workflow_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-reqparam-wf-"),
        engine="WDL",
        definitionZip=_bundle(),
        requestId=ctx.unique_name("sim2real-omics-reqparam-req-"),
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_workflow(id=workflow_id),
                             "ResourceNotFoundException"))
    left = ctx.time_left()
    left = _WORKFLOW_WAIT_S if left is None else left
    deadline = time.monotonic() + max(15.0, min(_WORKFLOW_WAIT_S, left - 60))
    workflow = omics.get_workflow(id=workflow_id)
    while workflow["status"] not in ("ACTIVE", "FAILED") and time.monotonic() < deadline:
        time.sleep(2)
        workflow = omics.get_workflow(id=workflow_id)
    assert workflow["status"] == "ACTIVE", f"workflow settled {workflow['status']!r}"
    template = workflow.get("parameterTemplate", {})
    optional = {k: v.get("optional") for k, v in template.items()}
    assert optional == {"sample_id": False, "read_group": True}, (
        f"parameter template marks optional as {optional!r}")

    run_name = ctx.unique_name("sim2real-omics-reqparam-run-")
    base = {"workflowId": workflow_id, "roleArn": role_arn, "outputUri": f"s3://{bucket}/out/",
            "name": run_name, "storageType": "DYNAMIC"}

    with_optional = _start_refusal(ctx, omics, {
        **base, "requestId": ctx.unique_name("sim2real-omics-reqparam-"),
        "parameters": {"read_group": "rg7"}})
    assert with_optional == ("ValidationException", "Missing workflow parameters: sample_id"), (
        f"leaving out sample_id beside read_group was answered {with_optional!r}")

    bare = _start_refusal(ctx, omics, {
        **base, "requestId": ctx.unique_name("sim2real-omics-reqparam-")})
    assert bare == ("ValidationException", "Missing workflow parameters: sample_id"), (
        f"a request with no parameters was answered {bare!r}")

    # The legal neighbour: only the required input is supplied; the run is accepted, completes,
    # and its output joins that value with the optional input's default.
    run_ids: list = []
    ctx.on_cleanup(lambda: _remove_run_streams(logs, run_ids))
    started = _start(ctx, omics, {
        **base, "requestId": ctx.unique_name("sim2real-omics-reqparam-"),
        "parameters": {"sample_id": "S9"}}, run_ids)
    run_id = started["id"]
    assert run_id.isdigit(), f"StartRun answered a non-numeric run id: {started!r}"
    done = _poll(ctx, lambda: omics.get_run(id=run_id), lambda r: r["status"] in _TERMINAL,
                 _RUN_WAIT_S, f"run {run_id} reaching a terminal state")
    assert done["status"] == "COMPLETED", (
        f"the run given sample_id ended {done['status']!r}: {done.get('failureReason')!r}")
    assert done.get("parameters") == {"sample_id": "S9"}, (
        f"the accepted run holds parameters {done.get('parameters')!r}")
    assert done.get("runOutputUri") == f"s3://{bucket}/out/{run_id}", (
        f"the accepted run writes under {done.get('runOutputUri')!r}")
    outputs = s3.get_object(Bucket=bucket, Key=f"out/{run_id}/logs/outputs.json")["Body"].read()
    assert json.loads(outputs) == {"name_sample.named": "S9:rg0"}, (
        f"the accepted run wrote outputs {outputs!r}")

    def runs_named() -> list:
        return [r["id"] for page in omics.get_paginator("list_runs").paginate(name=run_name)
                for r in page["items"] if r.get("name") == run_name]

    listed = _poll(ctx, runs_named, lambda ids: run_id in ids, 120.0,
                   f"ListRuns listing run {run_id}")
    assert listed == [run_id], (
        f"ListRuns under the shared name holds {len(listed)} run(s); only the accepted one belongs")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
