"""gjwr-one-role-backs-jobs-in-both-regions."""

from __future__ import annotations

import json
import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-one-role-backs-jobs-in-both-regions"
GROUP = "global-namespaces"
SERVICES = ["glue", "iam", "s3"]


@tags("axis:happy-path", "concern:e2e", "plane:control", "cap:c1")
def run(ctx) -> None:
    """One IAM role is the same entity from both regions' clients and can back a Glue job in each.

    GetRole returns one RoleId from both regions; each region's job stores the role ARN verbatim,
    and BatchGetJobs in each region finds only that region's job.
    """
    home, other = ctx.region, _other_region(ctx)
    tok = ctx.unique_name("sim2real-gjwr-both-")
    arn = _make_role(ctx, tok)
    ids = {r: ctx.client("iam", region=r).get_role(RoleName=tok)["Role"]["RoleId"] for r in (home, other)}
    assert ids[home] == ids[other], f"GetRole returned different RoleIds per region: {ids!r}"

    bucket = _make_bucket(ctx, home, f"{tok}-assets")
    jobs = {r: _make_job(ctx, r, f"{tok}-{r}", arn, bucket) for r in (home, other)}
    for region, job_name in jobs.items():
        glue = ctx.client("glue", region=region)
        stored = glue.get_job(JobName=job_name)["Job"]["Role"]
        assert stored == arn, f"{region}: the job stores Role {stored!r}, expected {arn!r}"
        mine = sorted(j["Name"] for j in glue.batch_get_jobs(JobNames=list(jobs.values()))["Jobs"])
        assert mine == [job_name], f"{region}: BatchGetJobs over both names found {mine!r}, expected [{job_name!r}]"


_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
_GLUE_SERVICE_POLICY = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"


def _other_region(ctx) -> str:
    """The second region of the pair, derived from ctx.region so the pair never collapses to one."""
    # Region literals, deliberately: the pair is the check's subject, not a resource location; any
    # two distinct commercial regions grade the same claim.
    return "us-east-1" if ctx.region != "us-east-1" else "us-west-2"


def _error_code(fn) -> str:
    """The botocore Error.Code fn() raises; raises itself on unexpected SUCCESS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response.get("Error", {}).get("Code", "")
    raise AssertionError("the call under test SUCCEEDED where real AWS refuses it")


def _bucket_region(s3, bucket: str) -> str:
    """GetBucketLocation, normalised: us-east-1 is reported as a null LocationConstraint."""
    return s3.get_bucket_location(Bucket=bucket).get("LocationConstraint") or "us-east-1"


def _make_bucket(ctx, region: str, name: str) -> str:
    """A bucket in `region`, with an emptying delete registered immediately after the create."""
    s3 = ctx.client("s3", region=region)
    if region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": region})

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
    return name


def _make_role(ctx, name: str) -> str:
    """The Glue execution role: trusted by glue.amazonaws.com, AWSGlueServiceRole attached."""
    iam = ctx.client("iam")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": "glue-job-wrong-deployment-region"}])["Role"]["Arn"]

    def _net() -> None:
        try:
            for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=name)
        except Exception as exc:  # noqa: BLE001
            teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
            if teardown_code not in ("NoSuchEntity",):
                raise RuntimeError(f"role {name}: {type(exc).__name__}: {exc}") from exc

    ctx.on_cleanup(_net)
    iam.attach_role_policy(RoleName=name, PolicyArn=_GLUE_SERVICE_POLICY)
    return arn


def _make_job(ctx, region: str, name: str, role_arn: str, bucket: str) -> str:
    """The misdeployed job's shape: glueetl on Glue 4.0, script and TempDir in `bucket`."""
    glue = ctx.client("glue", region=region)
    glue.create_job(
        Name=name, Role=role_arn, GlueVersion="4.0", MaxRetries=0, Timeout=2880,
        Command={"Name": "glueetl", "PythonVersion": "3",
                 "ScriptLocation": f"s3://{bucket}/scripts/role_analyzer.py"},
        DefaultArguments={"--TempDir": f"s3://{bucket}/temp/"})

    def _net() -> None:
        try:
            glue.delete_job(JobName=name)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"glue job {name} in {region}: {exc}") from exc

    ctx.on_cleanup(_net)
    return name


def _split_s3_uri(uri: str) -> tuple[str, str]:
    assert uri.startswith("s3://"), f"not an s3:// URI: {uri!r}"
    bucket, _, key = uri[len("s3://"):].partition("/")
    return bucket, key


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
