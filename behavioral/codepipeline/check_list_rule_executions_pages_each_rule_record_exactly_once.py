"""list-rule-executions-pages-each-rule-record-exactly-once."""
from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-rule-executions-pages-each-rule-record-exactly-once"
GROUP = "pagination"
SERVICES = ["codepipeline"]

_TAG = "list-rule-executions-paging"
_KEY = "src/bundle.zip"
_STAGE = "Gate"
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Superseded", "Cancelled"}


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("readme.txt", "rule paging bundle\n")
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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                errors = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed}).get("Errors")
                if errors:
                    raise AssertionError(f"{len(errors)} object version(s) were not deleted: {errors[:2]!r}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_bucket(ctx, s3) -> str:
    bucket = ctx.unique_name("sim2real-cprp-").lower()[:63]
    kwargs = {"Bucket": bucket}
    # CreateBucket takes no LocationConstraint in us-east-1, the default Region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


def _make_role(ctx, iam, bucket: str) -> str:
    name = ctx.unique_name("sim2real-cprp-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": _TAG}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetBucketVersioning",
                   "s3:GetBucketAcl", "s3:GetBucketLocation", "s3:PutObject"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}]}
    iam.put_role_policy(RoleName=name, PolicyName="bucket-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="bucket-access"),
                             "NoSuchEntity"))
    return arn


def _rule(name: str, variable: str, value: str) -> dict:
    return {
        "name": name,
        "ruleTypeId": {"category": "Rule", "owner": "AWS", "provider": "VariableCheck", "version": "1"},
        "configuration": {"Variable": variable, "Value": value, "Operator": "EQ"},
    }


def _stop_and_settle(cp, pipeline: str) -> None:
    """Stops every running execution of the pipeline and waits until each one is terminal."""
    summaries = cp.list_pipeline_executions(pipelineName=pipeline)["pipelineExecutionSummaries"]
    live = [s["pipelineExecutionId"] for s in summaries if s["status"] == "InProgress"]
    for eid in live:
        cp.stop_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=eid, abandon=True,
                                   reason="check teardown")
    deadline = time.monotonic() + 25
    for eid in live:
        while True:
            status = cp.get_pipeline_execution(pipelineName=pipeline, pipelineExecutionId=eid)[
                "pipelineExecution"]["status"]
            if status in _TERMINAL:
                break
            if time.monotonic() > deadline:
                raise AssertionError(f"an execution was still {status!r} after its stop request")
            time.sleep(2)


def _create_pipeline(ctx, cp, declaration: dict) -> None:
    # A freshly created role can be refused until IAM propagates it to CodePipeline.
    for attempt in range(8):
        try:
            cp.create_pipeline(pipeline=declaration, tags=[{"key": "sim2real", "value": _TAG}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidStructureException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    name = declaration["name"]
    ctx.on_cleanup(_teardown(lambda: cp.delete_pipeline(name=name), "PipelineNotFoundException"))
    ctx.on_cleanup(lambda: _stop_and_settle(cp, name))


def _settled_rule_records(cp, pipeline: str, want: int) -> list:
    deadline = time.monotonic() + 180
    records: list = []
    while time.monotonic() < deadline:
        records = cp.list_rule_executions(pipelineName=pipeline)["ruleExecutionDetails"]
        if len(records) >= want and all(r["status"] in _TERMINAL for r in records):
            return records
        time.sleep(2)
    raise AssertionError(f"expected {want} terminal rule records, last listing was {records!r}")


def _pages(cp, pipeline: str, size: int) -> list:
    pages, token = [], None
    for _ in range(10):
        kwargs = {"pipelineName": pipeline, "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        resp = cp.list_rule_executions(**kwargs)
        pages.append(resp["ruleExecutionDetails"])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"paging at maxResults={size} had not ended after 10 pages")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging ListRuleExecutions at maxResults 1 and 2 returns each of an entry condition's rule records
    exactly once, the last page carries no nextToken, and each record resolves its source variable.
    """
    s3, iam, cp = ctx.client("s3"), ctx.client("iam"), ctx.client("codepipeline")
    bucket = _make_bucket(ctx, s3)
    body = _bundle()
    s3.put_object(Bucket=bucket, Key=_KEY, Body=body)
    role_arn = _make_role(ctx, iam, bucket)

    rules = [
        _rule("KeyMatches", "#{SourceVariables.ObjectKey}", _KEY),
        _rule("BucketMatches", "#{SourceVariables.BucketName}", bucket),
        _rule("ETagMatches", "#{SourceVariables.ETag}", hashlib.md5(body).hexdigest()),
    ]
    pipeline = ctx.unique_name("sim2real-cprp-pipe-")
    _create_pipeline(ctx, cp, {
        "name": pipeline,
        "roleArn": role_arn,
        "pipelineType": "V2",
        "artifactStore": {"type": "S3", "location": bucket},
        "stages": [
            {"name": "Source", "actions": [{
                "name": "Fetch",
                "namespace": "SourceVariables",
                "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"},
                "outputArtifacts": [{"name": "Bundle"}],
                "configuration": {"S3Bucket": bucket, "S3ObjectKey": _KEY, "PollForSourceChanges": "false"},
            }]},
            {"name": _STAGE,
             "beforeEntry": {"conditions": [{"result": "FAIL", "rules": rules}]},
             "actions": [{
                 "name": "Hold",
                 "actionTypeId": {"category": "Approval", "owner": "AWS", "provider": "Manual", "version": "1"},
             }]},
        ],
    })

    full = _settled_rule_records(cp, pipeline, len(rules))
    by_id = {r["ruleExecutionId"]: r for r in full}
    assert len(full) == len(rules) == len(by_id), (
        f"expected {len(rules)} distinct rule records, got {len(full)} with {len(by_id)} distinct ids"
    )
    assert sorted(r["ruleName"] for r in full) == sorted(r["name"] for r in rules), (
        f"rule names listed: {sorted(r['ruleName'] for r in full)!r}"
    )
    assert {(r["stageName"], r["status"]) for r in full} == {(_STAGE, "Succeeded")}, (
        f"stage/status pairs listed: {sorted({(r['stageName'], r['status']) for r in full})!r}"
    )
    want_resolved = {r["name"]: r["configuration"]["Value"] for r in rules}
    got_resolved = {r["ruleName"]: r["input"]["resolvedConfiguration"].get("Variable") for r in full}
    assert got_resolved == want_resolved, (
        f"source variables resolved to {got_resolved!r}, expected {want_resolved!r}"
    )

    for size in (1, 2):
        pages = _pages(cp, pipeline, size)
        sizes = [len(p) for p in pages]
        expected_sizes = [size] * (len(rules) // size) + ([len(rules) % size] if len(rules) % size else [])
        assert sizes == expected_sizes, f"maxResults={size}: page sizes {sizes!r}, expected {expected_sizes!r}"
        paged_ids = [r["ruleExecutionId"] for p in pages for r in p]
        assert sorted(paged_ids) == sorted(by_id), (
            f"maxResults={size}: paged ids {len(paged_ids)} ({len(set(paged_ids))} distinct) "
            f"do not equal the {len(by_id)} unpaged ids"
        )
        for p in pages:
            for r in p:
                assert r == by_id[r["ruleExecutionId"]], (
                    f"maxResults={size}: paged record for {r['ruleName']!r} differs from the unpaged one"
                )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
