"""import-csv-put-without-kms-encryption-header-rejected."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "import-csv-put-without-kms-encryption-header-rejected"
GROUP = "user-import"
SERVICES = ["cognito-idp", "s3"]

_MARK = {"sim2real": "import-csv-sse-header"}
_TERMINAL = {"Succeeded", "Failed", "Stopped", "Expired"}
_RUNNING = {"Pending", "InProgress", "Stopping"}


def _gone(undo, *missing: str):
    """Cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _import_role(ctx, iam) -> str:
    """A role Cognito assumes to write the job's CloudWatch Logs stream."""
    name = ctx.unique_name("sim2real-xsvc-imp-role-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "cognito-idp.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "import-csv-sse-header"}])["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    writes = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                  "logs:DescribeLogStreams", "logs:PutLogEvents"],
                       "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/cognito/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="import-logs", PolicyDocument=json.dumps(writes))
    ctx.on_cleanup(_gone(lambda: iam.delete_role_policy(RoleName=name, PolicyName="import-logs"),
                         "NoSuchEntity"))
    return arn


def _drop_import_logs(logs, pool_id: str, budget_s: float = 90.0) -> None:
    """Delete every log group the pool's import jobs wrote, until reads find none left."""
    prefix = f"/aws/cognito/userpools/{pool_id}"
    deadline = time.monotonic() + budget_s
    clean_reads = 0
    while clean_reads < 2:
        found = [g["logGroupName"] for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix=prefix) for g in page["logGroups"]]
        if not found:
            clean_reads += 1
        else:
            clean_reads = 0
            for name in found:
                try:
                    logs.delete_log_group(logGroupName=name)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
        if clean_reads < 2:
            if time.monotonic() > deadline:
                raise AssertionError(f"import log groups under {prefix} kept reappearing")
            time.sleep(2)


def _put(url: str, body: bytes, headers: dict) -> tuple[int, dict, bytes]:
    """PUT to the URL: status, lower-cased response headers and body."""
    req = urllib.request.Request(url, data=body, method="PUT", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _s3_error(body: bytes) -> tuple[str, str]:
    root = ET.fromstring(body)
    return root.findtext("Code"), root.findtext("Message")


def _csv(header: list, username: str, email: str) -> bytes:
    # A password_hash column is accepted only by a job that names its hashing algorithm.
    header = [col for col in header if col != "password_hash"]
    values = {"cognito:username": username, "cognito:mfa_enabled": "false",
              "email": email, "email_verified": "true"}
    row = [values.get(col, "") for col in header]
    return (",".join(header) + "\n" + ",".join(row) + "\n").encode()


def _start_when_role_usable(idp, pool_id: str, job_id: str, attempts: int = 8) -> dict:
    """StartUserImportJob, retried while a just-created role is not yet assumable."""
    delay = 2.0
    for i in range(attempts):
        try:
            return idp.start_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "PreconditionNotMetException" or "csv" in err["Message"] or i == attempts - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 15.0)
    raise AssertionError("unreachable")


def _settle_job(idp, pool_id: str, job_id: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        job = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
        if job["Status"] in _TERMINAL:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"import job still {job['Status']!r} after {budget_s}s")
        time.sleep(2)


def _stop_and_settle(idp, pool_id: str, job_id: str) -> None:
    job = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]
    if job["Status"] in _RUNNING:
        try:
            idp.stop_user_import_job(UserPoolId=pool_id, JobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "PreconditionNotMetException":
                raise
        _settle_job(idp, pool_id, job_id, budget_s=60.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """An import job's presigned upload URL refuses a CSV sent without the
    x-amz-server-side-encryption: aws:kms header and stores nothing; the same PUT with the
    header is stored KMS-encrypted, as S3 reports, and the job then imports the user it names.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/cognito-user-pools-using-import-tool.html
    """
    idp = ctx.client("cognito-idp")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _import_role(ctx, iam)

    pool_name = ctx.unique_name("sim2real-xsvc-imp-pool-")
    pool_id = idp.create_user_pool(PoolName=pool_name, UserPoolTags=_MARK)["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_import_logs(logs, pool_id))
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    header = idp.get_csv_header(UserPoolId=pool_id)["CSVHeader"]
    assert "cognito:username" in header, f"CSV header lacks cognito:username: {header!r}"
    username = ctx.unique_name("sim2real-imported-")
    body = _csv(header, username, "success@simulator.amazonses.com")

    job = idp.create_user_import_job(UserPoolId=pool_id, JobName=ctx.unique_name("sim2real-imp-"),
                                     CloudWatchLogsRoleArn=role_arn)["UserImportJob"]
    job_id = job["JobId"]
    assert job["Status"] == "Created", f"a new import job has status {job['Status']!r}"
    ctx.on_cleanup(lambda: _stop_and_settle(idp, pool_id, job_id))
    upload_url = ctx.endpoint_url(job["PreSignedUrl"])

    # The upload omits only the server-side-encryption header, which the URL signs.
    status, refused_headers, raw = _put(upload_url, body, {"Content-Type": "text/csv"})
    assert status == 403, f"a PUT without the encryption header answered {status}: {raw[:300]!r}"
    got = _s3_error(raw)
    expected = ("SignatureDoesNotMatch", "The request signature we calculated does not match the "
                "signature you provided. Check your key and signing method.")
    assert got == expected, f"a PUT without the encryption header was refused with {got!r}, expected {expected!r}"
    assert "x-amz-server-side-encryption" not in refused_headers, (
        f"S3 reported encryption on a refused PUT: {refused_headers.get('x-amz-server-side-encryption')!r}")

    # Nothing was stored: the job still has no CSV to start from.
    got = _refusal(lambda: idp.start_user_import_job(UserPoolId=pool_id, JobId=job_id))
    expected = ("PreconditionNotMetException", f"No csv file was uploaded for {job_id}")
    assert got == expected, f"starting after the refused upload gave {got!r}, expected {expected!r}"
    still = idp.describe_user_import_job(UserPoolId=pool_id, JobId=job_id)["UserImportJob"]["Status"]
    assert still == "Created", f"the job left Created after a refused upload: {still!r}"

    # The identical PUT with the header is stored.
    status, stored_headers, raw = _put(upload_url, body, {"Content-Type": "text/csv",
                                                         "x-amz-server-side-encryption": "aws:kms"})
    assert status == 200, f"a PUT with the encryption header answered {status}: {raw[:300]!r}"
    # S3 itself reports the stored object as encrypted under a KMS key.
    sse = stored_headers.get("x-amz-server-side-encryption")
    assert sse == "aws:kms", f"S3 stored the CSV with server-side encryption {sse!r}, expected 'aws:kms'"
    assert "x-amz-server-side-encryption-aws-kms-key-id" in stored_headers, (
        f"S3 named no KMS key for the stored CSV; response headers {sorted(stored_headers)!r}")

    _start_when_role_usable(idp, pool_id, job_id)
    done = _settle_job(idp, pool_id, job_id)
    assert done["Status"] == "Succeeded", f"import job ended {done['Status']!r}: {done.get('CompletionMessage')!r}"
    counts = (done.get("ImportedUsers"), done.get("SkippedUsers"), done.get("FailedUsers"))
    assert counts == (1, 0, 0), f"imported/skipped/failed were {counts!r}, expected (1, 0, 0)"

    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert user["UserStatus"] == "RESET_REQUIRED", (
        f"an imported user without a password hash has status {user['UserStatus']!r}")
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    assert attrs.get("email") == "success@simulator.amazonses.com", f"imported attributes {attrs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
