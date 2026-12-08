"""threat-model-job-stop-reaches-stopped."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "threat-model-job-stop-reaches-stopped"
GROUP = "jobs"
SERVICES = ["securityagent"]

_JOB_ID = re.compile(r"^tj-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MODEL_ID = re.compile(r"^tm-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SPACE_ID = re.compile(r"^as-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TERMINAL = ("STOPPED", "FAILED", "COMPLETED")
_DESIGN_DOC = (
    "# Order intake service\n\n"
    "Clients submit orders over HTTPS to a public API. The API validates the request,\n"
    "stores the order in a database and returns an order id. Operators read orders\n"
    "through an internal dashboard that signs in with corporate single sign-on.\n"
)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket_and_delete(s3, bucket: str) -> None:
    try:
        listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    """Deletes the group until three reads in a row find it gone: late streams recreate it."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2.0)


def _job(sa, space_id: str, job_id: str) -> dict:
    got = sa.batch_get_threat_model_jobs(agentSpaceId=space_id, threatModelJobIds=[job_id])
    jobs = got.get("threatModelJobs", [])
    assert len(jobs) == 1 and not got.get("notFound"), (
        f"BatchGetThreatModelJobs should return exactly the one job, got {len(jobs)} job(s) "
        f"and notFound={got.get('notFound')!r}"
    )
    return jobs[0]


def _wait_terminal(sa, space_id: str, job_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        job = _job(sa, space_id, job_id)
        if job["status"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['status']!r} after {budget_s:.0f}s")
        time.sleep(2.0)


def _stop_and_settle(sa, space_id: str, job_id: str, ctx) -> None:
    """Stops the job if it still runs and waits until it is terminal, before its role goes."""
    if _job(sa, space_id, job_id)["status"] in ("IN_PROGRESS", "PAUSED"):
        sa.stop_threat_model_job(agentSpaceId=space_id, threatModelJobId=job_id)
    _wait_terminal(sa, space_id, job_id, max(30.0, min(600.0, ctx.time_left() - 20.0)))


def _jobs_of(sa, space_id: str, tm_id: str) -> list:
    found, token = [], None
    for _ in range(20):
        kwargs = {"agentSpaceId": space_id, "threatModelId": tm_id}
        if token:
            kwargs["nextToken"] = token
        page = sa.list_threat_model_jobs(**kwargs)
        found.extend(page.get("threatModelJobSummaries", []))
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListThreatModelJobs kept returning a nextToken after 20 pages")


def _create_threat_model(sa, **kwargs) -> str:
    """CreateThreatModel, retried while IAM has not yet propagated the new role to the service."""
    for attempt in range(10):
        try:
            return sa.create_threat_model(**kwargs)["threatModelId"]
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "ValidationException" or "sts:AssumeRole" not in msg or attempt == 9:
                raise
            time.sleep(min(2.0 * 2**attempt, 15.0))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A started threat model job lists under its own threat model only, and StopThreatModelJob
    takes it to STOPPED (stopped by the user) as both BatchGetThreatModelJobs and the listing report;
    stopping it again is accepted and leaves it STOPPED.
    """
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-tmdocs-").lower()
    params = {"Bucket": bucket}
    # us-east-1 takes no LocationConstraint; every other Region needs its own.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_bucket_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    doc_uri = f"s3://{bucket}/design/order-intake.md"
    s3.put_object(Bucket=bucket, Key="design/order-intake.md", Body=_DESIGN_DOC.encode())

    log_group = ctx.unique_name("sim2real-behav-tmlogs-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _reap_log_group(logs, log_group))
    log_group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:{log_group}"

    role_name = ctx.unique_name("sim2real-behav-tmrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "securityagent.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # The job reads its scope document and writes its run log into the check's own log group.
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "logs:DescribeLogStreams",
                ],
                "Resource": [log_group_arn, f"{log_group_arn}:*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="docs-and-logs", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="docs-and-logs"), "NoSuchEntity")
    )

    space_id = sa.create_agent_space(
        name=ctx.unique_name("sim2real-behav-tmspace-"),
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"], "logGroups": [log_group_arn]},
    )["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))
    assert _SPACE_ID.match(space_id), f"agentSpaceId should look like as-<uuid>, got {space_id!r}"

    title = ctx.unique_name("sim2real-behav-tm-")
    tm_id = _create_threat_model(
        sa,
        title=title,
        agentSpaceId=space_id,
        description="Order intake service design review",
        scopeDocs=[{"s3Location": doc_uri}],
        serviceRole=role_arn,
        logConfig={"logGroup": log_group},
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[tm_id]),
            "ResourceNotFoundException",
        )
    )
    assert _MODEL_ID.match(tm_id), f"threatModelId should look like tm-<uuid>, got {tm_id!r}"
    idle_id = _create_threat_model(
        sa,
        title=ctx.unique_name("sim2real-behav-tm-idle-"),
        agentSpaceId=space_id,
        scopeDocs=[{"s3Location": doc_uri}],
        serviceRole=role_arn,
    )
    ctx.on_cleanup(
        _teardown(
            lambda: sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[idle_id]),
            "ResourceNotFoundException",
        )
    )
    assert _MODEL_ID.match(idle_id), f"threatModelId should look like tm-<uuid>, got {idle_id!r}"

    started = sa.start_threat_model_job(agentSpaceId=space_id, threatModelId=tm_id)
    job_id = started["threatModelJobId"]
    ctx.on_cleanup(lambda: _stop_and_settle(sa, space_id, job_id, ctx))
    assert _JOB_ID.match(job_id), f"threatModelJobId should look like tj-<uuid>, got {job_id!r}"
    assert started.get("threatModelId") == tm_id, f"job names threat model {started.get('threatModelId')!r}"
    assert started.get("agentSpaceId") == space_id, f"job names agent space {started.get('agentSpaceId')!r}"
    assert started.get("title") == title, f"job title should be the threat model's {title!r}: {started.get('title')!r}"
    assert started.get("status") in ("IN_PROGRESS", "COMPLETED", "FAILED"), f"start status {started.get('status')!r}"

    listed = _jobs_of(sa, space_id, tm_id)
    assert [j["threatModelJobId"] for j in listed] == [job_id], (
        f"ListThreatModelJobs should list exactly the started job, got {len(listed)} entr(ies)"
    )
    assert listed[0]["threatModelId"] == tm_id, f"listed job names threat model {listed[0]['threatModelId']!r}"
    idle_jobs = _jobs_of(sa, space_id, idle_id)
    assert idle_jobs == [], f"a threat model never run should list no jobs, got {len(idle_jobs)}"

    stopped = sa.stop_threat_model_job(agentSpaceId=space_id, threatModelJobId=job_id)
    stopped.pop("ResponseMetadata", None)
    assert stopped == {}, f"StopThreatModelJob output should be empty, got {stopped!r}"

    final = _wait_terminal(sa, space_id, job_id, max(30.0, min(600.0, ctx.time_left() - 120.0)))
    assert final["status"] == "STOPPED", f"a stopped job should end STOPPED, got {final['status']!r}"
    err = final.get("errorInformation") or {}
    assert err.get("code") == "STOPPED_BY_USER", f"errorInformation.code should be STOPPED_BY_USER: {err!r}"
    assert final.get("executionEndTime") and final["executionEndTime"] >= final["executionStartTime"], (
        f"a stopped job should carry an end time not before its start: "
        f"start={final.get('executionStartTime')!r} end={final.get('executionEndTime')!r}"
    )
    assert final.get("scopeDocs") == [{"s3Location": doc_uri}], f"job scopeDocs {final.get('scopeDocs')!r}"

    deadline = time.monotonic() + max(10.0, min(120.0, ctx.time_left() - 60.0))
    while True:
        summary = [j for j in _jobs_of(sa, space_id, tm_id) if j["threatModelJobId"] == job_id]
        if summary and summary[0].get("status") == "STOPPED":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never reported the job STOPPED: {summary!r}")
        time.sleep(2.0)

    again = sa.stop_threat_model_job(agentSpaceId=space_id, threatModelJobId=job_id)
    again.pop("ResponseMetadata", None)
    assert again == {}, f"stopping a stopped job should be accepted with an empty output, got {again!r}"
    after = _job(sa, space_id, job_id)
    assert after["status"] == "STOPPED", f"a second stop moved the job to {after['status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
