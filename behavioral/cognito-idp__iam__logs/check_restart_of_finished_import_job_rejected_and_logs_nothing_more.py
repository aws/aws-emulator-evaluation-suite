"""restart-of-finished-import-job-rejected-and-logs-nothing-more."""

from __future__ import annotations

import csv
import io
import json
import time
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restart-of-finished-import-job-rejected-and-logs-nothing-more"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A finished import job cannot be started again: the refusal leaves the job, its imported users
    and the result lines its role delivered to the import log stream exactly as the one run left them.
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

    job_name = "sim2real-single-run"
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
    member = "imported-once"
    rows = [
        {
            "cognito:username": member,
            "email": "success@simulator.amazonses.com",
            "email_verified": "true",
            "cognito:mfa_enabled": "false",
        }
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
    assert final["ImportedUsers"] == 1, f"the run imported {final['ImportedUsers']!r} user(s)"

    # Positive control: the one run's result line reaches the stream; its latency sizes the window.
    stream = f"{job_id}/{job_name}"
    done_line = "[SUCCEEDED] Line Number 2 - The import succeeded."
    began = time.monotonic()
    while True:
        lines = _messages(logs, group, stream)
        if done_line in lines:
            break
        assert time.monotonic() - began < _LOG_BUDGET_S, f"the job's log stream holds {lines!r}"
        time.sleep(2)
    latency = time.monotonic() - began
    delivered = sorted(lines)

    code, message = _refusal(lambda: idp.start_user_import_job(UserPoolId=pool_id, JobId=job_id))
    assert code == "PreconditionNotMetException", f"restarting the finished job answered {code!r}"
    expected = f"{job_id} is not in the created state."
    assert message == expected, f"restart refusal message was {message!r}, expected {expected!r}"

    after = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
    state = (after["Status"], after["ImportedUsers"], after["FailedUsers"], after["SkippedUsers"])
    assert state == ("Succeeded", 1, 0, 0), f"after the refused restart the job reads {state!r}"
    window = max(10.0, 3 * latency)
    hold_until = time.monotonic() + window
    while True:
        extra = sorted(_messages(logs, group, stream))
        assert extra == delivered, f"the stream changed after the refused restart: {extra!r}"
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserStatus"]
    assert status == "RESET_REQUIRED", f"the imported user's status is {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
