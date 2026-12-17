"""list-action-executions-default-page-is-100."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-action-executions-default-page-is-100"
GROUP = "pagination"
SERVICES = ["codepipeline"]

_SOURCE_KEY = "release/bundle.zip"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("notes.txt", "release candidate for an action history read\n")
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(ctx, read, done, what: str, budget_s: float = 240.0):
    """Poll ``read`` until ``done`` holds, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + min(budget_s, left - 30 if left else budget_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15)


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for page in pages
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for i in range(0, len(doomed), 500):
        errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed[i:i + 500]}).get("Errors")
        if errors:
            raise AssertionError(f"could not delete {len(errors)} object version(s): {errors[:2]!r}")
    s3.delete_bucket(Bucket=bucket)


def _source_bucket(ctx, s3) -> tuple[str, str, bytes]:
    bucket = ctx.unique_name("sim2real-cp-src-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    body = _bundle()
    version_id = s3.put_object(Bucket=bucket, Key=_SOURCE_KEY, Body=body)["VersionId"]
    return bucket, version_id, body


def _service_role(ctx, iam, bucket: str, *extra: dict) -> str:
    name = ctx.unique_name("sim2real-cp-svc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codepipeline.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "s3:GetObject", "s3:GetObjectVersion", "s3:PutObject",
                "s3:GetBucketVersioning", "s3:GetBucketAcl", "s3:GetBucketLocation",
                "s3:GetObjectTagging", "s3:GetObjectVersionTagging", "s3:ListBucket",
            ],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }, *extra],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"), "NoSuchEntity"
    ))
    return arn


def _create_pipeline(cp, declaration: dict, **extra) -> None:
    """A fresh service role can be refused as unassumable for a few seconds; retry only that."""
    for attempt in range(10):
        try:
            cp.create_pipeline(pipeline=declaration, **extra)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidStructureException" or "AssumeRole" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_then_delete(ctx, cp, name: str) -> None:
    try:
        runs = cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "PipelineNotFoundException":
            return
        raise
    for run in runs:
        if run["status"] == "InProgress":
            cp.stop_pipeline_execution(
                pipelineName=name, pipelineExecutionId=run["pipelineExecutionId"], abandon=True
            )
    for run in runs:
        _wait(
            ctx,
            lambda rid=run["pipelineExecutionId"]: cp.get_pipeline_execution(
                pipelineName=name, pipelineExecutionId=rid
            )["pipelineExecution"]["status"],
            lambda status: status in _TERMINAL,
            "the execution to stop",
            budget_s=90,
        )
    _teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException")()


_GATE_WIDTH = 50
_RUNS = 2
_TOTAL = _RUNS * (_GATE_WIDTH + 1)



def _refusal(call) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {str(answer)[:300]}")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListActionExecutions without maxResults returns at most 100 entries and a nextToken that
    reaches the rest, so two executions of 51 actions each span two pages.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cp = ctx.client("codepipeline")

    bucket, _, _ = _source_bucket(ctx, s3)
    role_arn = _service_role(ctx, iam, bucket)
    name = ctx.unique_name("sim2real-cp-wide-")
    reviewers = [f"Reviewer{i:03d}" for i in range(_GATE_WIDTH)]
    declaration = {
        "name": name,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Fetch", "actions": [{
                "name": "Bundle",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3",
                                 "version": "1"},
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _SOURCE_KEY,
                                  "PollForSourceChanges": "false"},
                "outputArtifacts": [{"name": "BundleOut"}],
            }]},
            {"name": "Panel", "actions": [
                {"name": r, "runOrder": 1,
                 "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual",
                                  "version": "1"}}
                for r in reviewers
            ]},
        ],
    }
    _create_pipeline(cp, declaration, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _stop_then_delete(ctx, cp, name))

    first_run = _wait(
        ctx,
        lambda: cp.list_pipeline_executions(pipelineName=name)["pipelineExecutionSummaries"],
        lambda r: len(r) >= 1,
        "the execution pipeline creation starts",
    )[0]["pipelineExecutionId"]

    def _listed(scope=None):
        extra = {"filter": {"pipelineExecutionId": scope}} if scope else {}
        return [
            d
            for page in cp.get_paginator("list_action_executions").paginate(
                pipelineName=name, **extra
            )
            for d in page["actionExecutionDetails"]
        ]

    def _listed_once_visible(scope):
        # A just-started execution can be unknown to the history for a moment.
        try:
            return _listed(scope)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PipelineExecutionNotFoundException":
                raise
            return []

    _wait(ctx, lambda: _listed_once_visible(first_run), lambda e: len(e) == _GATE_WIDTH + 1,
          "the first execution to start every approval", budget_s=180)
    cp.stop_pipeline_execution(pipelineName=name, pipelineExecutionId=first_run, abandon=True,
                               reason="make room for the next release")
    _wait(
        ctx,
        lambda: cp.get_pipeline_execution(pipelineName=name, pipelineExecutionId=first_run)[
            "pipelineExecution"]["status"],
        lambda status: status in _TERMINAL,
        "the first execution to stop",
    )
    second_run = cp.start_pipeline_execution(name=name)["pipelineExecutionId"]
    assert second_run != first_run, "StartPipelineExecution returned the stopped execution's id"
    _wait(ctx, lambda: _listed_once_visible(second_run), lambda e: len(e) == _GATE_WIDTH + 1,
          "the second execution to start every approval", budget_s=180)

    listed = _listed()
    assert len(listed) == _TOTAL, (
        f"the pipeline's whole history lists {len(listed)} entries, expected {_TOTAL}"
    )
    assert {d["pipelineExecutionId"] for d in listed} == {first_run, second_run}, (
        f"listed entries belong to {len({d['pipelineExecutionId'] for d in listed})} executions"
    )

    first = cp.list_action_executions(pipelineName=name)
    first_names = [d["actionName"] for d in first["actionExecutionDetails"]]
    assert len(first_names) == 100, (
        f"a ListActionExecutions call without maxResults returned {len(first_names)} entries of "
        f"{_TOTAL}, expected the default page of 100"
    )
    assert first.get("nextToken"), f"the first page of 100 of {_TOTAL} entries carried no nextToken"

    second = cp.list_action_executions(pipelineName=name, nextToken=first["nextToken"])
    second_names = [d["actionName"] for d in second["actionExecutionDetails"]]
    assert len(second_names) == _TOTAL - 100, (
        f"the page after the first 100 entries held {len(second_names)} entries, "
        f"expected {_TOTAL - 100}"
    )
    assert "nextToken" not in second, "the last page still carried a nextToken"
    paged = sorted(d["actionExecutionId"] for d in
                   first["actionExecutionDetails"] + second["actionExecutionDetails"])
    assert paged == sorted(d["actionExecutionId"] for d in listed) and len(set(paged)) == _TOTAL, (
        f"the two pages hold {len(set(paged))} distinct entries, not the {_TOTAL} listed"
    )

    explicit = cp.list_action_executions(pipelineName=name, maxResults=100)
    assert len(explicit["actionExecutionDetails"]) == 100 and explicit.get("nextToken"), (
        f"maxResults=100 returned {len(explicit['actionExecutionDetails'])} entries"
    )
    refused = _refusal(lambda: cp.list_action_executions(pipelineName=name, maxResults=101))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 100",
    ), f"maxResults=101 was answered {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
