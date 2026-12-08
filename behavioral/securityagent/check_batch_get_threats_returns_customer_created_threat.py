"""batch-get-threats-returns-customer-created-threat."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-threats-returns-customer-created-threat"
GROUP = "state"
SERVICES = ["securityagent"]

_DOC = (
    "# Photo sharing service\n\n"
    "Users upload images through a signed URL; a resize worker writes thumbnails to a\n"
    "second bucket and a public gallery page lists them.\n"
)
_TERMINAL = {"STOPPED", "COMPLETED", "FAILED"}


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, name: str, bucket: str) -> str:
    """A role the agent space assumes to read the check's bucket, read itself and write its logs."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "securityagent.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:GetRole", "iam:SimulatePrincipalPolicy"],
                "Resource": arn,
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/securityagent/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="threat-model-access", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="threat-model-access"), "NoSuchEntity"
    ))
    return arn


def _reap_log_group(logs, name: str, budget_s: float) -> None:
    """Delete ``name`` until three consecutive reads find it absent; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} still present after {budget_s:.0f}s of deletes")
            time.sleep(2)


def _job_status(sa, space_id: str, job_id: str) -> str:
    jobs = sa.batch_get_threat_model_jobs(agentSpaceId=space_id, threatModelJobIds=[job_id])
    found = jobs["threatModelJobs"]
    assert len(found) == 1, f"the started job did not read back: {jobs!r}"
    return found[0]["status"]


def _stop_and_settle(ctx, sa, space_id: str, job_id: str) -> None:
    """Stop the job unless it already ended, then poll until it reaches a terminal status."""
    if _job_status(sa, space_id, job_id) not in _TERMINAL:
        try:
            sa.stop_threat_model_job(agentSpaceId=space_id, threatModelJobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException":
                raise
    deadline = time.monotonic() + max(60.0, min(900.0, ctx.time_left() - 60))
    delay = 2.0
    while True:
        status = _job_status(sa, space_id, job_id)
        if status in _TERMINAL:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"threat model job still {status!r} after its stop wait")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _create_threat_model(ctx, sa, **kwargs) -> dict:
    """CreateThreatModel, retried while IAM has not yet made the new role assumable (bounded)."""
    delay = 2.0
    for attempt in range(8):
        try:
            return sa.create_threat_model(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "ValidationException" and err.get("Message", "").startswith(
                "Failed to validate service role"
            )
            if not propagating or attempt == 7 or ctx.time_left() < 120:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A threat created under a threat model job the check started reads back through
    BatchGetThreats with the submitted fields and createdBy CUSTOMER, and is the one
    customer-created threat ListThreats returns for the job; an id never created lands in notFound.
    """
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-thr-")
    bucket = base.lower()
    key = "docs/photo-sharing.md"

    role_arn = _role(ctx, iam, base, bucket)

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_DOC.encode(), ContentType="text/markdown")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket"))

    space_id = sa.create_agent_space(
        name=base,
        description="threat owner",
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]},
        tags={"sim2real": CHECK},
    )["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))

    model = _create_threat_model(
        ctx, sa,
        agentSpaceId=space_id,
        title=f"{base}-photos",
        scopeDocs=[{"s3Location": f"s3://{bucket}/{key}"}],
        serviceRole=role_arn,
    )
    tm_id = model["threatModelId"]
    log_group = model["logConfig"]["logGroup"]
    # Registered before the job starts, so it runs after the job is stopped and the model deleted.
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group, max(30.0, min(120.0, ctx.time_left() - 10))))
    ctx.on_cleanup(_teardown(
        lambda: sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[tm_id]),
        "ResourceNotFoundException",
    ))

    job = sa.start_threat_model_job(agentSpaceId=space_id, threatModelId=tm_id)
    job_id = job["threatModelJobId"]
    ctx.on_cleanup(lambda: _stop_and_settle(ctx, sa, space_id, job_id))
    assert re.fullmatch(r"tj-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", job_id), (
        f"threatModelJobId has an unexpected shape: {job_id!r}"
    )

    submitted = {
        "title": "Thumbnail bucket readable by anyone",
        "statement": "An anonymous visitor can list the thumbnail bucket and read every resized image.",
        "severity": "HIGH",
        "stride": ["INFORMATION_DISCLOSURE"],
        "threatSource": "anonymous internet user",
        "threatAction": "enumerate and download thumbnails",
        "threatImpact": "private photos are disclosed",
        "impactedAssets": ["thumbnail bucket"],
        "recommendation": "Serve thumbnails through signed URLs only.",
    }
    threat = sa.create_threat(agentSpaceId=space_id, threatJobId=job_id, **submitted)
    threat_id = threat["threatId"]
    assert re.fullmatch(r"t-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", threat_id), (
        f"threatId has an unexpected shape: {threat_id!r}"
    )

    missing = "t-00000000-0000-0000-0000-000000000000"
    got = sa.batch_get_threats(agentSpaceId=space_id, threatIds=[threat_id, missing])
    threats = got["threats"]
    assert [t["threatId"] for t in threats] == [threat_id], (
        f"expected exactly the created threat, got ids {[t.get('threatId') for t in threats]!r}"
    )
    read = threats[0]
    for member, value in submitted.items():
        assert read.get(member) == value, f"{member} read back as {read.get(member)!r}, expected {value!r}"
    assert read["threatJobId"] == job_id, f"threatJobId was {read.get('threatJobId')!r}"
    assert read["createdBy"] == "CUSTOMER", f"createdBy was {read.get('createdBy')!r}, expected 'CUSTOMER'"
    assert got["notFound"] == [missing], f"notFound was {got['notFound']!r}, expected [{missing!r}]"

    # The job's own analysis may add threats of its own, so the exact set is the CUSTOMER ones.
    summaries = []
    kwargs = {"agentSpaceId": space_id, "threatJobId": job_id}
    for _ in range(20):
        page = sa.list_threats(**kwargs)
        summaries.extend(page.get("threats", []))
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    foreign_jobs = [t.get("threatJobId") for t in summaries if t.get("threatJobId") != job_id]
    assert not foreign_jobs, f"ListThreats for the job returned threats of {len(foreign_jobs)} other job(s)"
    customer = [t for t in summaries if t.get("createdBy") == "CUSTOMER"]
    assert [t.get("threatId") for t in customer] == [threat_id], (
        f"customer-created threats listed for the job were {[t.get('threatId') for t in customer]!r}, "
        f"expected only the created one"
    )
    assert customer[0].get("title") == submitted["title"], f"listed title was {customer[0].get('title')!r}"
    assert customer[0].get("severity") == "HIGH", f"listed severity was {customer[0].get('severity')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
