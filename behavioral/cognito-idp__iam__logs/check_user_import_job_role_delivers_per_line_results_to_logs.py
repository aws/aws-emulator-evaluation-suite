"""user-import-job-role-delivers-per-line-results-to-logs."""

from __future__ import annotations

import csv
import io
import json
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-import-job-role-delivers-per-line-results-to-logs"
GROUP = "import-logging"
SERVICES = ["cognito-idp", "iam", "logs"]

_JOB_BUDGET_S = 600.0
_LOG_BUDGET_S = 180.0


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


def _drop_log_group(logs, name: str, budget_s: float = 120.0) -> None:
    """Delete ``name`` until three reads in a row find it absent; raise if it keeps coming back."""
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
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(2)


def _once_role_settles(fn):
    """Call ``fn``, retried only while IAM has not yet made the new role's trust and policy usable."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PreconditionNotMetException" or attempt == 9:
                raise
        time.sleep(min(2**attempt, 15))
    raise AssertionError("unreachable")


def _csv(header: list[str], rows: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=header, restval="", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def _messages(logs, group: str, stream: str) -> list[str]:
    out: list[str] = []
    kwargs = {"logGroupName": group, "logStreamNames": [stream]}
    while True:
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return out
            raise
        out.extend(e["message"].strip() for e in page.get("events", []))
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:e2e", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An import job runs with the CloudWatch Logs role it names: the job echoes that role, and the
    role delivers one result line per CSV row to the pool's import log stream, with no user data.
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    pool_name = ctx.unique_name("sim2real-xsvc-import-")
    pool_id = idp.create_user_pool(
        PoolName=pool_name, AutoVerifiedAttributes=["email"], UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    group = f"/aws/cognito/userpools/{pool_id}/{pool_name}"
    ctx.on_cleanup(lambda: _drop_log_group(logs, group))

    role_name = ctx.unique_name("sim2real-xsvc-import-logs-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "cognito-idp.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    writer = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:DescribeLogStreams",
                    "logs:PutLogEvents",
                ],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/cognito/*",
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="import-log-writer", PolicyDocument=json.dumps(writer))
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="import-log-writer"),
            "NoSuchEntity",
        )
    )

    job_name = "sim2real-two-rows"
    job = _once_role_settles(
        lambda: idp.create_user_import_job(
            UserPoolId=pool_id, JobName=job_name, CloudWatchLogsRoleArn=role_arn
        )["UserImportJob"]
    )
    job_id = job["JobId"]
    assert job["CloudWatchLogsRoleArn"] == role_arn, (
        f"CreateUserImportJob echoed CloudWatchLogsRoleArn {job['CloudWatchLogsRoleArn']!r}"
    )

    # A password-hash column asks for a hashing algorithm on the job; this import carries none.
    header = [c for c in idp.get_csv_header(UserPoolId=pool_id)["CSVHeader"] if c != "password_hash"]
    first, second = "imported-first", "imported-second"
    rows = [
        {
            "cognito:username": first,
            "email": "success@simulator.amazonses.com",
            "email_verified": "true",
            "cognito:mfa_enabled": "false",
        },
        {
            "cognito:username": second,
            "email": "success@simulator.amazonses.com",
            "email_verified": "true",
            "cognito:mfa_enabled": "false",
        },
    ]
    url, route = ctx.endpoint_route(job["PreSignedUrl"])
    request = urllib.request.Request(
        url,
        data=_csv(header, rows),
        method="PUT",
        headers={"x-amz-server-side-encryption": "aws:kms", **route},
    )
    with urllib.request.urlopen(request, timeout=60) as resp:
        assert resp.status == 200, f"the CSV upload to the job's pre-signed URL answered {resp.status}"

    _once_role_settles(lambda: idp.start_user_import_job(UserPoolId=pool_id, JobId=job_id))
    deadline = time.monotonic() + min(_JOB_BUDGET_S, ctx.time_left() or _JOB_BUDGET_S)
    while True:
        final = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
        if final["Status"] in ("Succeeded", "Failed", "Stopped", "Expired"):
            break
        assert time.monotonic() < deadline, f"the import job is still {final['Status']!r}"
        time.sleep(2)
    assert final["Status"] == "Succeeded", (
        f"the import job ended {final['Status']!r}: {final.get('CompletionMessage')!r}"
    )
    assert final["CloudWatchLogsRoleArn"] == role_arn, (
        f"DescribeUserImportJob reports CloudWatchLogsRoleArn {final['CloudWatchLogsRoleArn']!r}"
    )
    counts = (final["ImportedUsers"], final["FailedUsers"], final["SkippedUsers"])
    assert counts == (2, 0, 0), f"imported/failed/skipped were {counts!r}, expected (2, 0, 0)"
    for username in (first, second):
        status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
        assert status == "RESET_REQUIRED", f"imported user {username} has status {status!r}"

    stream = f"{job_id}/{job_name}"
    want = {
        "[SUCCEEDED] Line Number 2 - The import succeeded.",
        "[SUCCEEDED] Line Number 3 - The import succeeded.",
    }
    log_deadline = time.monotonic() + _LOG_BUDGET_S
    while True:
        lines = _messages(logs, group, stream)
        if want <= set(lines):
            break
        assert time.monotonic() < log_deadline, f"the job's log stream holds {lines!r}"
        time.sleep(2)
    per_row = [m for m in lines if m.startswith("[")]
    assert sorted(per_row) == sorted(want), f"per-row result lines were {per_row!r}"
    leaked = [m for m in lines if first in m or second in m or "@" in m]
    assert leaked == [], f"the import log carries user data: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
