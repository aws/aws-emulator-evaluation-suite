"""last-accessed-job-id-read-by-another-principal-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-accessed-job-id-read-by-another-principal-rejected"
GROUP = "last-accessed"
SERVICES = ["iam"]

_REPORT_ACTIONS = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "iam:GenerateServiceLastAccessedDetails",
            "iam:GetServiceLastAccessedDetails",
            "iam:GetServiceLastAccessedDetailsWithEntities",
        ],
        "Resource": "*",
    }],
})


def _gone_ok(call, code):
    """Teardown running ``call()``; ``code`` alone means it was already deleted."""

    def go():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return go


def _refusal(fn):
    """(Code, Message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _cap(ctx, limit):
    left = ctx.time_left()
    return limit if left is None else max(5.0, min(limit, left / 4))


def _completed(read, job, budget_s):
    """Read job ``job`` through ``read`` until it leaves IN_PROGRESS; return its status."""
    stop = time.monotonic() + budget_s
    while True:
        status = _first_use(lambda: read(JobId=job))["JobStatus"]
        if status != "IN_PROGRESS":
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"a last-accessed job was still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


def _session(sts, role_arn, name):
    """Credentials of a session on ``role_arn``; a new trust policy is refused AccessDenied until it
    propagates, which no API reports, so that code alone is retried a bounded number of times."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=name)["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _job_id(job):
    """``job`` once it has the documented JobId form: 36 id characters."""
    assert isinstance(job, str) and re.fullmatch(r"[\w-]{36}", job), f"JobId {job!r} is not 36 id characters"
    return job


def _first_use(fn):
    """``fn()``; a session's new permissions are refused AccessDenied until they propagate."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A last-accessed JobId is readable only by the principal that generated it: a role session
    allowed to read reports reads its own job but is refused another principal's, both ways.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetails.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    base = ctx.unique_name("sim2real-jobown-")
    label = [{"Key": "sim2real", "Value": base}]

    subject = f"{base}-subject"
    subject_arn = iam.create_user(UserName=subject, Tags=label)["User"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda u=subject: iam.delete_user(UserName=u), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:user/{re.escape(subject)}", subject_arn), (
        f"the new user's ARN {subject_arn!r} does not name the user in this account"
    )

    trust = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    })
    role_arn = iam.create_role(RoleName=base, AssumeRolePolicyDocument=trust, Tags=label)["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda r=base: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(base)}", role_arn), (
        f"the new role's ARN {role_arn!r} does not name the role in this account"
    )
    iam.put_role_policy(RoleName=base, PolicyName="reports", PolicyDocument=_REPORT_ACTIONS)
    ctx.on_cleanup(_gone_ok(
        lambda r=base: iam.delete_role_policy(RoleName=r, PolicyName="reports"), "NoSuchEntity"
    ))

    creds = _session(sts, role_arn, "sim2real-reader")
    reader = ctx.client("iam", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    own_job = _job_id(iam.generate_service_last_accessed_details(Arn=subject_arn)["JobId"])
    status = _completed(iam.get_service_last_accessed_details, own_job, _cap(ctx, 120.0))
    assert status == "COMPLETED", f"the generating principal's own job ended {status!r}"

    session_job = _job_id(_first_use(
        lambda: reader.generate_service_last_accessed_details(Arn=subject_arn)["JobId"]
    ))
    assert session_job != own_job, "the role session's job reused the caller's JobId"
    status = _completed(reader.get_service_last_accessed_details, session_job, _cap(ctx, 120.0))
    assert status == "COMPLETED", f"the role session's own job ended {status!r}"

    own_entities = _first_use(lambda: reader.get_service_last_accessed_details_with_entities(
        JobId=session_job, ServiceNamespace="iam"
    ))
    assert own_entities["JobStatus"] == "COMPLETED", (
        f"the role session reading its own job's entities saw {own_entities['JobStatus']!r}"
    )

    crossed = _refusal(lambda: reader.get_service_last_accessed_details(JobId=own_job))
    assert crossed == ("NoSuchEntity", f"Job {own_job} does not exist."), (
        f"the role session reading the caller's job answered {crossed!r}"
    )
    crossed_entities = _refusal(lambda: reader.get_service_last_accessed_details_with_entities(
        JobId=own_job, ServiceNamespace="iam"
    ))
    assert crossed_entities == ("NoSuchEntity", f"Job {own_job} does not exist."), (
        f"the role session reading the caller's job entities answered {crossed_entities!r}"
    )
    reverse = _refusal(lambda: iam.get_service_last_accessed_details(JobId=session_job))
    assert reverse == ("NoSuchEntity", f"Job {session_job} does not exist."), (
        f"the caller reading the role session's job answered {reverse!r}"
    )

    # The refused reads leave both jobs intact for their own principals.
    mine = iam.get_service_last_accessed_details(JobId=own_job)
    theirs = reader.get_service_last_accessed_details(JobId=session_job)
    assert (mine["JobStatus"], theirs["JobStatus"]) == ("COMPLETED", "COMPLETED"), (
        f"after the refusals the owners read {mine['JobStatus']!r} and {theirs['JobStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
