"""start-run-undeclared-workflow-parameter-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-run-undeclared-workflow-parameter-rejected"
GROUP = "start-run"
SERVICES = ["omics"]

_WORKFLOW_WAIT_S = 300.0
_RUN_WAIT_S = 900.0
_LOG_GROUP = "/aws/omics/WorkflowLog"
_RUN_DONE = ("COMPLETED", "FAILED", "CANCELLED", "DELETED")
# A numeric run group id no account holds, so a request naming it is refused before any run.
_ABSENT_RUN_GROUP = "9999999999"

_MAIN_WDL = """version 1.0

workflow tag_sample {
  input {
    String sample_tag = "none"
  }
  output {
    String tag_out = sample_tag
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


def _zip_of_main() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("main.wdl", _MAIN_WDL)
    return buf.getvalue()


def _wait(ctx, read, done, cap_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` when the capped deadline passes."""
    left = ctx.time_left()
    left = cap_s if left is None else left
    deadline = time.monotonic() + max(15.0, min(cap_s, left - 60))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r} when the wait ran out")
        time.sleep(2)


def _run_status(omics, run_id: str):
    """The run's status, or None once GetRun no longer finds it."""
    try:
        return omics.get_run(id=run_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _cancel_and_delete_run(ctx, omics, run_id: str) -> None:
    """Stop the run if it is still active, wait for a terminal state, then delete it and wait
    until GetRun no longer finds it."""
    status = _run_status(omics, run_id)
    if status is None:
        return
    if status not in _RUN_DONE:
        _teardown(lambda: omics.cancel_run(id=run_id), "ResourceNotFoundException")()
        status = _wait(ctx, lambda: _run_status(omics, run_id),
                       lambda st: st is None or st in _RUN_DONE, 300.0, f"run {run_id} stopping")
    if status is not None and status != "DELETED":
        _teardown(lambda: omics.delete_run(id=run_id), "ResourceNotFoundException")()
    _wait(ctx, lambda: _run_status(omics, run_id), lambda st: st in (None, "DELETED"), 300.0,
          f"run {run_id} being deleted")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise AssertionError(f"DeleteObjects left {len(errors)} object(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _run_log_streams(logs, run_ids: list) -> list:
    """Streams a run writes in the shared workflow log group: run/<id>, run/<id>/... and
    manifest/run/<id>/..., matched on a whole id so no other run's stream is named."""
    found = []
    for run_id in run_ids:
        for root in (f"run/{run_id}", f"manifest/run/{run_id}"):
            try:
                pages = logs.get_paginator("describe_log_streams").paginate(
                    logGroupName=_LOG_GROUP, logStreamNamePrefix=root)
                found += [st["logStreamName"] for page in pages for st in page["logStreams"]
                          if st["logStreamName"] == root or st["logStreamName"].startswith(root + "/")]
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
    return found


def _delete_run_logs(logs, run_ids: list) -> None:
    for name in _run_log_streams(logs, run_ids):
        _teardown(lambda n=name: logs.delete_log_stream(logGroupName=_LOG_GROUP, logStreamName=n),
                  "ResourceNotFoundException")()
    survivors = _run_log_streams(logs, run_ids)
    if survivors:
        raise AssertionError(f"{len(survivors)} run log stream(s) survived their delete: {survivors!r}")


def _refused(ctx, omics, request: dict) -> tuple[str, str]:
    """(code, message) StartRun refuses ``request`` with; an accepted run is removed, then raises."""
    for attempt in range(7):
        try:
            accepted = omics.start_run(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            role_pending = err["Code"] == "ValidationException" and request["roleArn"] in err["Message"]
            if (role_pending or err["Code"] == "ThrottlingException") and attempt < 6:
                time.sleep(min(2 ** (attempt + 1), 20))
                continue
            return err["Code"], err["Message"]
        ctx.on_cleanup(lambda rid=accepted["id"]: _cancel_and_delete_run(ctx, omics, rid))
        raise AssertionError(f"StartRun accepted a request it should refuse: {accepted!r}")
    raise AssertionError("StartRun retry loop ended without an answer")


def _accepted(ctx, omics, request: dict, run_ids: list) -> dict:
    """StartRun expected to succeed; the run is queued for removal before anything is asserted."""
    for attempt in range(7):
        try:
            started = omics.start_run(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            role_pending = err["Code"] == "ValidationException" and (
                request["roleArn"] in err["Message"] or err["Message"] == "CloudWatch Logs access denied")
            if (role_pending or err["Code"] == "ThrottlingException") and attempt < 6:
                time.sleep(min(2 ** (attempt + 1), 20))
                continue
            raise
        run_ids.append(started["id"])
        ctx.on_cleanup(lambda rid=started["id"]: _cancel_and_delete_run(ctx, omics, rid))
        return started
    raise AssertionError("StartRun retry loop ended without an answer")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """StartRun naming an undeclared workflow parameter is refused with ValidationException, an
    absent run group wins over that refusal, and the declared parameter alone runs to COMPLETED
    and writes its value as the workflow output."""
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-omics-srparam-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-omics-srparam-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    scope = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetObject", "s3:PutObject"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                    "logs:DescribeLogStreams"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{_LOG_GROUP}:*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="output-bucket", PolicyDocument=json.dumps(scope))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="output-bucket"),
                             "NoSuchEntity"))

    workflow_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-omics-srparam-wf-"),
        engine="WDL",
        definitionZip=_zip_of_main(),
        requestId=ctx.unique_name("sim2real-omics-srparam-req-"),
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: omics.delete_workflow(id=workflow_id),
                             "ResourceNotFoundException"))
    left = ctx.time_left()
    left = _WORKFLOW_WAIT_S if left is None else left
    deadline = time.monotonic() + max(15.0, min(_WORKFLOW_WAIT_S, left - 60))
    while True:
        workflow = omics.get_workflow(id=workflow_id)
        if workflow["status"] in ("ACTIVE", "FAILED") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert workflow["status"] == "ACTIVE", f"workflow settled {workflow['status']!r}"
    assert set(workflow.get("parameterTemplate", {})) == {"sample_tag"}, (
        f"workflow declares {sorted(workflow.get('parameterTemplate', {}))!r}")

    run_name = ctx.unique_name("sim2real-omics-srparam-run-")

    def request(parameters: dict, **extra) -> dict:
        return {
            "workflowId": workflow_id,
            "roleArn": role_arn,
            "outputUri": f"s3://{bucket}/runs/",
            "requestId": ctx.unique_name("sim2real-omics-srparam-"),
            "name": run_name,
            "storageType": "DYNAMIC",
            "parameters": parameters,
            **extra,
        }

    refusal = _refused(ctx, omics, request({"sample_tag": "s1", "lane_id": "L002"}))
    assert refusal == ("ValidationException", "Unexpected workflow parameters: lane_id"), (
        f"the undeclared parameter lane_id was answered {refusal!r}")

    # An absent run group is resolved before the parameters are checked: it wins over the
    # undeclared parameter, and it is the whole answer for the declared one.
    group_missing = ("ResourceNotFoundException", f"Run group {_ABSENT_RUN_GROUP} not found")
    both = _refused(ctx, omics, request({"sample_tag": "s1", "lane_id": "L002"},
                                        runGroupId=_ABSENT_RUN_GROUP))
    assert both == group_missing, f"undeclared parameter in an absent run group: {both!r}"
    neighbour = _refused(ctx, omics, request({"sample_tag": "s1"}, runGroupId=_ABSENT_RUN_GROUP))
    assert neighbour == group_missing, f"declared parameter in an absent run group: {neighbour!r}"

    # The legal neighbour: the same request with only the declared parameter is accepted and
    # runs to COMPLETED holding exactly that parameter.
    run_ids: list = []
    ctx.on_cleanup(lambda: _delete_run_logs(logs, run_ids))
    started = _accepted(ctx, omics, request({"sample_tag": "s1"}), run_ids)
    run_id = started["id"]
    assert run_id.isdigit(), f"StartRun answered a non-numeric run id: {started!r}"
    final = _wait(ctx, lambda: omics.get_run(id=run_id), lambda r: r["status"] in _RUN_DONE,
                  _RUN_WAIT_S, f"run {run_id} finishing")
    assert final["status"] == "COMPLETED", (
        f"the declared-only run ended {final['status']!r}: {final.get('failureReason')!r}")
    assert final.get("parameters") == {"sample_tag": "s1"}, (
        f"the accepted run holds parameters {final.get('parameters')!r}")
    assert final.get("runOutputUri") == f"s3://{bucket}/runs/{run_id}", (
        f"the accepted run writes under {final.get('runOutputUri')!r}")
    written = s3.get_object(Bucket=bucket, Key=f"runs/{run_id}/logs/outputs.json")["Body"].read()
    assert json.loads(written) == {"tag_sample.tag_out": "s1"}, (
        f"the accepted run wrote outputs {written!r}")

    def named_runs() -> list:
        return [r["id"] for page in omics.get_paginator("list_runs").paginate(name=run_name)
                for r in page["items"] if r.get("name") == run_name]

    listed = _wait(ctx, named_runs, lambda ids: run_id in ids, 120.0,
                   f"ListRuns showing run {run_id}")
    assert listed == [run_id], (
        f"ListRuns under the shared name holds {len(listed)} run(s); only the accepted one belongs")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
