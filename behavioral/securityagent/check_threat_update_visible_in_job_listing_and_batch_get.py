"""threat-update-visible-in-job-listing-and-batch-get."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "threat-update-visible-in-job-listing-and-batch-get"
GROUP = "threats"
SERVICES = ["securityagent"]

# A stopped threat model job takes a few minutes to settle into a terminal status.
_JOB_STOP_BUDGET_S = 600
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_THREAT_ID = re.compile(rf"^t-{_UUID}$")
_SPACE_ID = re.compile(rf"^as-{_UUID}$")
_MODEL_ID = re.compile(rf"^tm-{_UUID}$")
_JOB_ID = re.compile(rf"^tj-{_UUID}$")
_JOB_DONE = {"COMPLETED", "FAILED", "STOPPED"}
_SCOPE_KEY = "scope/booking-portal.md"
_SCOPE_TEXT = (
    b"# Booking portal\n\nGuests reserve rooms through a web form; staff confirm bookings and "
    b"issue refunds from a back-office page.\n"
)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _job_status(sa, space_id: str, job_id: str) -> str:
    out = sa.batch_get_threat_model_jobs(agentSpaceId=space_id, threatModelJobIds=[job_id])
    jobs = out.get("threatModelJobs", [])
    assert len(jobs) == 1 and jobs[0]["threatModelJobId"] == job_id, (
        f"BatchGetThreatModelJobs answered {jobs!r}, notFound {out.get('notFound')!r}"
    )
    return jobs[0]["status"]


def _stop_job(ctx, sa, space_id: str, job_id: str) -> str:
    """Stop the job and poll until it reports a terminal status, which it returns."""
    sa.stop_threat_model_job(agentSpaceId=space_id, threatModelJobId=job_id)
    deadline = time.monotonic() + max(60.0, min(_JOB_STOP_BUDGET_S, ctx.time_left() - 90))
    while True:
        status = _job_status(sa, space_id, job_id)
        if status in _JOB_DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"threat model job {job_id} still {status!r} after StopThreatModelJob")
        time.sleep(2)


def _reap_log_group(logs, name: str, budget_s: float = 90.0) -> None:
    """Delete the job's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(2)


def _delete_model(sa, space_id: str, model_id: str) -> None:
    out = sa.batch_delete_threat_models(agentSpaceId=space_id, threatModelIds=[model_id])
    left = [f for f in out.get("failed", []) if f.get("reason") != "Threat model not found"]
    if left:
        raise AssertionError(f"the threat model was not deleted: {left!r}")


def _threats(sa, space_id: str, job_id: str) -> dict:
    """Every threat the job lists, by id, paged one at a time."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"agentSpaceId": space_id, "threatJobId": job_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = sa.list_threats(**kwargs)
        assert len(page["threats"]) <= 1, f"maxResults=1 returned {len(page['threats'])} threats"
        found.update({t["threatId"]: t for t in page["threats"]})
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError(f"ListThreats kept paging past 20 pages; saw {sorted(found)!r}")


def _poll_threats(ctx, sa, space_id: str, job_id: str, ready) -> dict:
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 60))
    while True:
        listed = _threats(sa, space_id, job_id)
        if ready(listed) or time.monotonic() > deadline:
            return listed
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Threats a customer adds under a stopped threat model job are listed for that job; an update
    to one threat's status and severity is seen by ListThreats, and with its comments by
    BatchGetThreats, while the job's other threat keeps its own values in both reads."""
    sa = ctx.client("securityagent")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-behav-threats-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key=_SCOPE_KEY, Body=_SCOPE_TEXT)
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=_SCOPE_KEY))

    space_name = ctx.unique_name("sim2real-behav-threats-space-")
    role_name = ctx.unique_name("sim2real-behav-threats-role-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "securityagent.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(assume), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # The job writes to its own log group; without these grants it would fail in the background.
    permissions = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/scope/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/securityagent/{space_name}/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="job-access", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="job-access"), "NoSuchEntity")
    )

    space_id = sa.create_agent_space(
        name=space_name,
        awsResources={"iamRoles": [role_arn], "s3Buckets": [f"arn:aws:s3:::{bucket}"]},
        tags={"sim2real": CHECK},
    )["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: sa.delete_agent_space(agentSpaceId=space_id), "ResourceNotFoundException"))
    assert _SPACE_ID.match(space_id), f"CreateAgentSpace returned id {space_id!r}"

    model = None
    for attempt in range(10):
        try:
            model = sa.create_threat_model(
                agentSpaceId=space_id,
                title="booking-portal",
                serviceRole=role_arn,
                scopeDocs=[{"s3Location": f"s3://{bucket}/{_SCOPE_KEY}"}],
            )
            break
        except ClientError as exc:
            # A new role is refused as not assumable until IAM has propagated it.
            if "sts:AssumeRole" not in exc.response["Error"]["Message"] or attempt == 9:
                raise
            time.sleep(min(2**attempt, 16))
    model_id = model["threatModelId"]
    ctx.on_cleanup(lambda: _delete_model(sa, space_id, model_id))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/securityagent/{space_name}/{model_id}"))
    assert _MODEL_ID.match(model_id), f"CreateThreatModel returned id {model_id!r}"

    job = sa.start_threat_model_job(agentSpaceId=space_id, threatModelId=model_id)
    job_id = job["threatModelJobId"]
    ctx.on_cleanup(lambda: _stop_job(ctx, sa, space_id, job_id))
    assert _JOB_ID.match(job_id), f"StartThreatModelJob returned id {job_id!r}"
    assert job.get("threatModelId") == model_id, f"StartThreatModelJob named model {job.get('threatModelId')!r}"
    final = _stop_job(ctx, sa, space_id, job_id)
    assert final in _JOB_DONE, f"a job stopped right after it started ended {final!r}"

    drafts = {
        "guest-account-takeover": {
            "statement": "Reused guest passwords let an attacker cancel other guests' bookings.",
            "severity": "HIGH",
            "stride": ["SPOOFING"],
        },
        "refund-tampering": {
            "statement": "A staff member edits a refund amount after approval.",
            "severity": "MEDIUM",
            "stride": ["TAMPERING", "REPUDIATION"],
        },
    }
    ids = {}
    for title, fields in drafts.items():
        made = sa.create_threat(agentSpaceId=space_id, threatJobId=job_id, title=title, **fields)
        assert _THREAT_ID.match(made["threatId"]), f"CreateThreat returned id {made['threatId']!r}"
        echoed = (made.get("threatJobId"), made.get("title"), made.get("severity"), made.get("stride"))
        assert echoed == (job_id, title, fields["severity"], fields["stride"]), f"CreateThreat echoed {echoed!r}"
        assert made.get("createdBy") == "CUSTOMER", f"a customer's threat was created by {made.get('createdBy')!r}"
        ids[title] = made["threatId"]
    changed, untouched = ids["guest-account-takeover"], ids["refund-tampering"]

    listed = _poll_threats(ctx, sa, space_id, job_id, lambda got: set(ids.values()) <= set(got))
    assert set(ids.values()) <= set(listed), f"ListThreats for the job held {sorted(listed)!r}"
    assert listed[changed].get("severity") == "HIGH", f"listed before the update as {listed[changed]!r}"

    note = "Guests must now confirm cancellations by email."
    updated = sa.update_threat(
        agentSpaceId=space_id, threatId=changed, status="DISMISSED", severity="LOW", comments=note
    )
    after_update = (updated.get("status"), updated.get("severity"), updated.get("comments"), updated.get("updatedBy"))
    assert after_update == ("DISMISSED", "LOW", note, "CUSTOMER"), f"UpdateThreat answered {after_update!r}"
    kept = (updated.get("title"), updated.get("statement"), updated.get("stride"), updated.get("threatJobId"))
    expected_kept = ("guest-account-takeover", drafts["guest-account-takeover"]["statement"], ["SPOOFING"], job_id)
    assert kept == expected_kept, f"UpdateThreat changed fields it was not sent: {kept!r}"

    relisted = _poll_threats(
        ctx, sa, space_id, job_id, lambda got: got.get(changed, {}).get("status") == "DISMISSED"
    )
    row = relisted[changed]
    assert (row.get("status"), row.get("severity")) == ("DISMISSED", "LOW"), f"ListThreats shows {row!r}"
    other = relisted[untouched]
    assert (other.get("severity"), other.get("status")) == ("MEDIUM", None), (
        f"the threat that was not updated now lists as {other!r}"
    )

    batch = sa.batch_get_threats(agentSpaceId=space_id, threatIds=[changed, untouched])
    assert batch.get("notFound", []) == [], f"BatchGetThreats reported {batch.get('notFound')!r} missing"
    full = {t["threatId"]: t for t in batch["threats"]}
    got_changed = (full[changed].get("comments"), full[changed].get("status"), full[changed].get("severity"))
    assert got_changed == (note, "DISMISSED", "LOW"), f"BatchGetThreats returned the updated threat as {full[changed]!r}"
    got_other = (full[untouched].get("comments"), full[untouched].get("status"), full[untouched].get("severity"))
    assert got_other == (None, None, "MEDIUM"), f"BatchGetThreats returned the other threat as {full[untouched]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
