"""env-scan-raises-one-issue-with-validation-evidence-for-concatenated-sql."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "env-scan-raises-one-issue-with-validation-evidence-for-concatenated-sql"
GROUP = "data-plane"
SERVICES = ["continuum"]

ROLE_PATH = "/continuum/integrations/"
ROLE_NOT_ASSUMABLE = (
    "The supplied IAM role could not be assumed. Verify it uses the /continuum/integrations/ path, "
    "trusts the Continuum service principal, and requires the supplied external ID."
)
SOURCE = (
    "import sqlite3\n\n\n"
    "def find_user(conn, username):\n"
    "    query = \"SELECT id, name FROM users WHERE name = '\" + username + \"'\"\n"
    "    return conn.execute(query).fetchall()\n"
)
UNKNOWN_ID = "0" * 32
FINDING_DONE = ("CONFIRMED", "DISCARDED", "NOT_PURSUED")
# A scan builds and scans the archive, then validates what it found; each stage takes minutes.
_SCAN_S = 1500.0
_FINDING_S = 900.0
_EVIDENCE_S = 1200.0
# IAM exposes no condition to poll for a new role becoming assumable.
_PROPAGATION_S = 90.0


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A scan of an archive whose only function builds SQL by string concatenation confirms a finding
    in that file and raises exactly one issue (the budget is one), linked both ways, whose
    validation evidence becomes readable; unknown issue, artifact and finding ids answer 404.
    """
    continuum = ctx.client("continuum")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-probe-continuum-src-")
    # S3 refuses a LocationConstraint naming us-east-1.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_object(Bucket=bucket, Key="code/app.zip", Body=_archive(), ContentType="application/zip")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key="code/app.zip"))

    external_id = ctx.unique_name("sim2real-probe-ext-")
    role = ctx.unique_name("sim2real-probe-continuum-role-")
    role_arn = _create_role(ctx, iam, role, external_id, bucket)
    created = _while_role_settles(
        ctx,
        lambda: continuum.create_integration(
            name=ctx.unique_name("sim2real-probe-continuum-int-"),
            providerConfiguration={
                "s3": {"bucket": bucket, "roleArn": role_arn, "externalId": external_id}
            },
            tags={"sim2real": CHECK},
        ),
    )
    integration_id = created["integrationId"]
    ctx.on_cleanup(lambda: _delete_integration(continuum, integration_id))
    assert re.fullmatch(r"[0-9a-f]{32}", integration_id), f"integrationId {integration_id!r}"

    env = continuum.create_environment(
        name=ctx.unique_name("sim2real-probe-continuum-env-"),
        configuration={
            "codeConfiguration": {
                "sourceConfiguration": {"s3Sources": [{"integrationId": integration_id}]},
                "environmentConfiguration": {
                    "scanFrequency": "PT0H",
                    "patchCreationPolicy": "DISABLED",
                    "focusMode": "FOCUSED",
                    "issueBudget": {"maxIssuesPerScan": 1},
                },
            }
        },
    )
    environment_id = env["environmentId"]
    ctx.on_cleanup(lambda: continuum.delete_environment(environmentId=environment_id))
    env_arn = f"arn:aws:continuum:{ctx.region}:{ctx.account}:environments/{environment_id}"
    assert env["environmentArn"] == env_arn, f"CreateEnvironment returned {env['environmentArn']!r}"

    latest = _poll(
        ctx,
        _SCAN_S,
        lambda: continuum.get_environment(environmentId=environment_id)["configuration"][
            "codeConfiguration"
        ].get("latestScan"),
        lambda scan: scan is not None and scan["status"] in ("SUCCEEDED", "FAILED"),
        "the environment's first scan to end",
    )
    assert (latest["status"], latest["origin"]) == ("SUCCEEDED", "SCHEDULED"), (
        f"the environment's first scan ended {latest['status']!r} with origin {latest['origin']!r}"
    )
    scan_id = latest["scanRunId"]
    assert re.fullmatch(r"[0-9a-f]{32}", scan_id), f"scanRunId {scan_id!r}"

    def scan_findings():
        items = continuum.list_code_findings(environmentId=environment_id)["items"]
        return [f for f in items if f.get("scanRunId") == scan_id]

    findings = _poll(
        ctx,
        _FINDING_S,
        scan_findings,
        lambda fs: bool(fs) and all(f["status"] in FINDING_DONE for f in fs),
        "the scan's findings to be validated",
    )
    confirmed = [f for f in findings if f["status"] == "CONFIRMED"]
    assert [f["filePath"].rsplit("/", 1)[-1] for f in confirmed] == ["users.py"], (
        f"the scan confirmed findings in {[f['filePath'] for f in confirmed]!r}"
    )
    finding = confirmed[0]
    issue_id = finding.get("createdIssueId")
    assert issue_id and re.fullmatch(r"[0-9a-f]{32}", issue_id), (
        f"the confirmed finding names createdIssueId {issue_id!r}"
    )

    issues = continuum.list_code_issues(environmentId=environment_id)["items"]
    assert [i["issueId"] for i in issues] == [issue_id], (
        f"the environment lists issues {[i['issueId'] for i in issues]!r}, not only {issue_id!r}"
    )
    issue = continuum.get_code_issue(environmentId=environment_id, issueId=issue_id)
    assert issue["issueArn"] == f"{env_arn}/code-issues/{issue_id}", f"issueArn {issue['issueArn']!r}"
    assert finding["findingId"] in issue["findingIds"], (
        f"the issue cites findings {issue['findingIds']!r}, not {finding['findingId']!r}"
    )

    evidence = _poll(
        ctx,
        _EVIDENCE_S,
        lambda: [
            a
            for a in continuum.list_code_issue_artifacts(
                environmentId=environment_id, issueId=issue_id
            )["items"]
            if a["artifactType"] == "VALIDATION_EVIDENCE"
        ],
        bool,
        "the issue's validation evidence",
    )
    listed = evidence[0]
    artifact = continuum.get_code_issue_artifact(
        environmentId=environment_id, issueId=issue_id, artifactId=listed["artifactId"]
    )
    assert (artifact["artifactId"], artifact["artifactType"], artifact["mediaType"]) == (
        listed["artifactId"],
        "VALIDATION_EVIDENCE",
        "application/json",
    ), f"GetCodeIssueArtifact answered {artifact['artifactType']!r} {artifact['mediaType']!r}"
    body = artifact["body"] if isinstance(artifact["body"], dict) else json.loads(artifact["body"])
    assert isinstance(body.get("validationEvidence"), dict), (
        f"the validation evidence body holds keys {sorted(body)!r}"
    )

    for label, call, message in (
        (
            "GetCodeIssue",
            lambda: continuum.get_code_issue(environmentId=environment_id, issueId=UNKNOWN_ID),
            f"Issue '{UNKNOWN_ID}' not found.",
        ),
        (
            "ListCodeIssueArtifacts",
            lambda: continuum.list_code_issue_artifacts(
                environmentId=environment_id, issueId=UNKNOWN_ID
            ),
            f"Issue '{UNKNOWN_ID}' not found.",
        ),
        (
            "GetCodeIssueArtifact",
            lambda: continuum.get_code_issue_artifact(
                environmentId=environment_id, issueId=issue_id, artifactId=UNKNOWN_ID
            ),
            f"Issue artifact '{UNKNOWN_ID}' not found.",
        ),
        (
            "GetCodeFinding",
            lambda: continuum.get_code_finding(environmentId=environment_id, findingId=UNKNOWN_ID),
            f"Finding '{UNKNOWN_ID}' not found.",
        ),
    ):
        try:
            call()
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        else:
            raise AssertionError(f"{label} of an unknown id succeeded")
        assert got == ("ResourceNotFoundException", message), f"{label} of an unknown id answered {got!r}"


def _archive() -> bytes:
    """A zip archive holding the one source file."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app/users.py", SOURCE)
    return buf.getvalue()


def _create_role(ctx, iam, name: str, external_id: str, bucket: str) -> str:
    """A role at the integration path, trusted by the service under ``external_id``, reading ``bucket``."""
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "continuum.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"sts:ExternalId": external_id, "aws:SourceAccount": ctx.account}
                },
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        Path=ROLE_PATH,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:iam::{ctx.account}:role{re.escape(ROLE_PATH)}{re.escape(name)}", arn
    ), f"CreateRole returned Arn {arn!r}"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="read-source-bucket",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                        "Resource": f"arn:aws:s3:::{bucket}",
                    },
                    {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
                ],
            }
        ),
    )
    return arn


def _while_role_settles(ctx, call):
    """``call()``, re-sent while the role it names is not yet assumable (IAM propagation)."""
    deadline = time.monotonic() + _budget_s(ctx, _PROPAGATION_S)
    while True:
        try:
            return call()
        except ClientError as exc:
            error = exc.response["Error"]
            if (error["Code"], error.get("Message")) != ("AccessDeniedException", ROLE_NOT_ASSUMABLE):
                raise
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError("the run budget ended while the role was not assumable") from exc
                raise AssertionError(f"the role was still not assumable: {error!r}") from exc
        time.sleep(2.0)


def _poll(ctx, cap_s: float, probe, done, what: str):
    """``probe()`` once ``done`` holds for it; raises when the bounded wait runs out."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    delay = 1.0
    while True:
        last = probe()
        if done(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"the run budget ended waiting for {what}")
            raise AssertionError(f"timed out waiting for {what}; last read {last!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _delete_integration(continuum, integration_id: str) -> None:
    """Delete the integration; an already deleted one is fine."""
    try:
        continuum.delete_integration(integrationId=integration_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_role(iam, name: str) -> None:
    """Delete the role's inline policies, then the role; an already deleted one is fine."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _delete_bucket(s3, bucket: str) -> None:
    """Delete the emptied source bucket; an already deleted one is fine."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
