"""cancel-run-repeated-on-cancelled-run-accepted."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-run-repeated-on-cancelled-run-accepted"
GROUP = "state"
SERVICES = ["omics"]

# A workflow with no task: the run pulls no container and computes only a literal output.
_WDL = """version 1.0

workflow cancel_target {
  output {
    String marker = "never-produced"
  }
}
"""

_RUN_TERMINAL = {"COMPLETED", "FAILED", "CANCELLED", "DELETED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _wait(ctx, read, done, what: str, cap_s: float = 900.0):
    """Poll ``read()`` from a 2 s interval, backing off to 15 s, until ``done(value)``."""
    left = ctx.time_left()
    budget = cap_s if left is None else min(cap_s, max(left - 90.0, 30.0))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _zip_definition() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.wdl", _WDL)
    return buf.getvalue()


def _run_state(omics, run_id: str) -> str:
    try:
        return omics.get_run(id=run_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _workflow_state(omics, workflow_id: str) -> str:
    try:
        return omics.get_workflow(id=workflow_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _start_run(omics, **kwargs) -> dict:
    """StartRun, retried while a role the check just created is not yet usable by the service."""
    delay = 2.0
    for attempt in range(8):
        try:
            return omics.start_run(**kwargs)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "ValidationException") or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("StartRun was never attempted")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A run cancelled before it finishes settles in CANCELLED; a repeated CancelRun on it is accepted
    and leaves it CANCELLED, and DeleteRun then removes the run so GetRun answers not found.

    Reference: https://docs.aws.amazon.com/omics/latest/dev/canceling-runs.html
    """
    omics = ctx.client("omics")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-omics-")
    create_args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-omics-run-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "omics.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                        "logs:DescribeLogStreams"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/omics/WorkflowLog:*"},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="run-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="run-access"), "NoSuchEntity"))

    workflow_id = omics.create_workflow(
        name=ctx.unique_name("sim2real-behav-wf-"), engine="WDL", definitionZip=_zip_definition(),
        requestId=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["id"]

    def _drop_workflow(wid=workflow_id) -> None:
        omics.delete_workflow(id=wid)
        _wait(ctx, lambda: _workflow_state(omics, wid), lambda s: s in ("GONE", "DELETED"),
              "workflow deletion", cap_s=120.0)

    ctx.on_cleanup(_teardown(_drop_workflow, "ResourceNotFoundException"))
    wf_status = _wait(ctx, lambda: _workflow_state(omics, workflow_id),
                      lambda s: s in ("ACTIVE", "FAILED", "GONE"), "workflow creation")
    assert wf_status == "ACTIVE", f"the workflow settled in {wf_status!r}, expected 'ACTIVE'"

    run_name = ctx.unique_name("sim2real-behav-run-")
    run_id = _start_run(
        omics, workflowId=workflow_id, roleArn=role_arn, name=run_name,
        outputUri=f"s3://{bucket}/out/", storageType="DYNAMIC", logLevel="OFF",
        requestId=str(uuid.uuid4()), tags={"sim2real": CHECK},
    )["id"]

    def _drop_run(rid=run_id) -> None:
        state = _run_state(omics, rid)
        if state == "GONE":
            return
        if state not in _RUN_TERMINAL:
            omics.cancel_run(id=rid)
            _wait(ctx, lambda: _run_state(omics, rid), lambda s: s in _RUN_TERMINAL | {"GONE"},
                  "run settling before delete", cap_s=300.0)
        omics.delete_run(id=rid)
        _wait(ctx, lambda: _run_state(omics, rid), lambda s: s == "GONE", "run deletion",
              cap_s=120.0)

    ctx.on_cleanup(_teardown(_drop_run, "ResourceNotFoundException"))

    omics.cancel_run(id=run_id)
    final = _wait(ctx, lambda: _run_state(omics, run_id), lambda s: s in _RUN_TERMINAL | {"GONE"},
                  "cancelled run")
    assert final == "CANCELLED", f"a run cancelled right after StartRun settled in {final!r}"

    listed = [
        r for page in omics.get_paginator("list_runs").paginate(name=run_name)
        for r in page["items"] if r["id"] == run_id
    ]
    assert [r["status"] for r in listed] == ["CANCELLED"], (
        f"ListRuns by name reported {[r.get('status') for r in listed]!r}, expected ['CANCELLED']"
    )

    again = omics.cancel_run(id=run_id)["ResponseMetadata"]["HTTPStatusCode"]
    assert again == 202, f"a repeated CancelRun on the CANCELLED run answered HTTP {again!r}"
    reads = [_run_state(omics, run_id) for _ in range(3)]
    assert reads == ["CANCELLED"] * 3, f"after the repeated CancelRun the run read {reads!r}"

    omics.delete_run(id=run_id)
    gone = _wait(ctx, lambda: _run_state(omics, run_id), lambda s: s == "GONE", "deleted run",
                 cap_s=300.0)
    assert gone == "GONE", f"GetRun after DeleteRun still answered {gone!r}"
    missing = _refusal(lambda: omics.get_run(id=run_id))
    assert missing == ("ResourceNotFoundException", f"Run {run_id} not found"), (
        f"GetRun on the deleted run answered {missing!r}"
    )
    dead = _refusal(lambda: omics.cancel_run(id=run_id))
    assert dead == ("ResourceNotFoundException", f"Run {run_id} not found"), (
        f"CancelRun on the deleted run answered {dead!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
