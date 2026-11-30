"""gjwr-role-name-reuse-through-the-other-region-client-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-role-name-reuse-through-the-other-region-client-rejected"
GROUP = "global-namespaces"
SERVICES = ["glue", "iam", "s3"]

_RUN_DEADLINE_S = 900.0


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c3")
def run(ctx) -> None:
    """A second CreateRole for the Glue role's name through the other region's client is refused,
    with the exact EntityAlreadyExists message, and the existing role keeps backing its Glue job
    across the attempt: an identical StartJobRun still succeeds once it is refused.
    """
    other = _other_region(ctx)
    tok = ctx.unique_name("sim2real-gjwr-role-")
    bucket = _make_bucket(ctx, tok)
    role_arn = _make_role(ctx, tok, bucket)
    job = _make_job(ctx, tok, role_arn, bucket)

    control = _run_until_role_usable(ctx, job)
    assert control["JobRunState"] == "SUCCEEDED", (
        f"the control run of {job!r} ended {control['JobRunState']!r}: {control.get('ErrorMessage')!r}"
    )

    other_trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    try:
        ctx.client("iam", region=other).create_role(
            RoleName=tok, AssumeRolePolicyDocument=json.dumps(other_trust))
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    else:
        raise AssertionError(
            f"CreateRole {tok!r} through a {other} client SUCCEEDED; the name must be reserved "
            "globally, not per regional endpoint"
        )
    assert code == "EntityAlreadyExists", (
        f"CreateRole {tok!r} through a {other} client raised {code!r}, expected EntityAlreadyExists"
    )
    expected_message = f"Role with name {tok} already exists."
    assert message == expected_message, f"expected message {expected_message!r}, got {message!r}"

    role = ctx.client("iam").get_role(RoleName=tok)["Role"]
    principals = [s.get("Principal", {}).get("Service") for s in role["AssumeRolePolicyDocument"]["Statement"]]
    assert (role["Arn"], principals) == (role_arn, ["glue.amazonaws.com"]), (
        f"after the refused create the role is {role['Arn']!r} trusting {principals!r}"
    )

    restored = _run(ctx, job)
    assert restored["JobRunState"] == "SUCCEEDED", (
        f"after the refused collision the identical job run ended {restored['JobRunState']!r}: "
        f"{restored.get('ErrorMessage')!r} -- the attempt must not have disturbed the role Glue depends on"
    )


# ===== helpers =====
_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
_GLUE_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"
_TERMINAL = ("SUCCEEDED", "FAILED", "STOPPED", "TIMEOUT", "ERROR")
_SCRIPT = b"print('sim2real glue job ran')\n"


def _other_region(ctx) -> str:
    """The second region of the pair, derived from ctx.region so the pair never collapses to one."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _ignore_not_found(fn) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise


def _make_bucket(ctx, tok: str) -> str:
    """A tagged bucket in ctx.region holding the job's script, emptied and deleted on cleanup."""
    name = f"{tok}-assets"
    s3 = ctx.client("s3")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def _net() -> None:
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                        for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
                if objs:
                    s3.delete_objects(Bucket=name, Delete={"Objects": objs})
            s3.delete_bucket(Bucket=name)
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("NoSuchBucket",):
                raise RuntimeError(f"bucket {name}: {type(exc).__name__}: {exc}") from exc

    ctx.on_cleanup(_net)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": tok}]})
    s3.put_object(Bucket=name, Key="scripts/role_analyzer.py", Body=_SCRIPT)
    return name


def _make_role(ctx, name: str, bucket: str) -> str:
    """The Glue job role: trusted by glue.amazonaws.com, AWSGlueServiceRole plus read of `bucket`."""
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": "glue-job-wrong-deployment-region"}])["Role"]["Arn"]

    def _net() -> None:
        _ignore_not_found(lambda: iam.delete_role_policy(RoleName=name, PolicyName="script-read"))
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        _ignore_not_found(lambda: iam.delete_role(RoleName=name))

    ctx.on_cleanup(_net)
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_SERVICE_POLICY)
    # ListBucket makes a missing key a 404 rather than a 403 for the job's own read.
    iam.put_role_policy(RoleName=name, PolicyName="script-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}))
    return arn


def _make_job(ctx, name: str, role_arn: str, bucket: str) -> str:
    """A minimal Python shell job reading its script from `bucket`, deleted on cleanup."""
    glue = ctx.client("glue")
    glue.create_job(Name=name, Role=role_arn, MaxRetries=0, Timeout=10, MaxCapacity=0.0625,
                    Command={"Name": "pythonshell", "PythonVersion": "3.9",
                             "ScriptLocation": f"s3://{bucket}/scripts/role_analyzer.py"},
                    Tags={"sim2real": "glue-job-wrong-deployment-region"})

    def _net() -> None:
        try:
            glue.delete_job(JobName=name)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"glue job {name}: {exc}") from exc

    ctx.on_cleanup(_net)
    return name


def _start_job_run(glue, job: str) -> str:
    """StartJobRun, retrying while the job's prior run still holds its concurrency slot."""
    deadline = time.monotonic() + 120.0
    while True:
        try:
            return glue.start_job_run(JobName=job)["JobRunId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConcurrentRunsExceededException" or time.monotonic() >= deadline:
                raise
            time.sleep(2.0)  # the prior run's terminal state can lag its concurrency slot release


def _run(ctx, job: str) -> dict:
    """StartJobRun, then poll GetJobRun to a terminal state."""
    glue = ctx.client("glue")
    run_id = _start_job_run(glue, job)
    left = ctx.time_left()
    deadline = time.monotonic() + (_RUN_DEADLINE_S if left is None else min(_RUN_DEADLINE_S, left))
    while True:
        jr = glue.get_job_run(JobName=job, RunId=run_id)["JobRun"]
        if jr["JobRunState"] in _TERMINAL:
            return jr
        if time.monotonic() >= deadline:
            raise AssertionError(f"job run {run_id} of {job} still {jr['JobRunState']!r} after {_RUN_DEADLINE_S}s")
        time.sleep(2.0)


def _run_until_role_usable(ctx, job: str) -> dict:
    """Run `job`, re-running while the fresh role is not yet assumable by Glue."""
    deadline = time.monotonic() + 180.0
    while True:
        jr = _run(ctx, job)
        reason = (jr.get("ErrorMessage") or "").lower()
        if jr["JobRunState"] != "FAILED" or "assume" not in reason or time.monotonic() >= deadline:
            return jr
        time.sleep(2.0)  # IAM propagation of a role created seconds ago


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
