"""gjwr-job-recreated-alone-in-expected-region-still-reads-the-old-regions-bucket."""

from __future__ import annotations

import json
import sys

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "gjwr-job-recreated-alone-in-expected-region-still-reads-the-old-regions-bucket"
GROUP = "job-dependencies"
SERVICES = ["glue", "iam", "s3"]


@tags("axis:happy-path", "concern:e2e", "plane:control", "cap:c1")
def run(ctx) -> None:
    """Copying a job's configuration into another region does not move its S3 dependencies.

    The copy's ScriptLocation and --TempDir still resolve, via GetBucketLocation, to a bucket in the
    deployment region, not the region the copy itself was created in.
    """
    deployed, expected = _other_region(ctx), ctx.region
    tok = ctx.unique_name("sim2real-gjwr-copy-")
    bucket = _make_bucket(ctx, deployed, f"{tok}-assets")
    role_arn = _make_role(ctx, tok)
    src = _make_job(ctx, deployed, f"{tok}-RoleReport", role_arn, bucket)

    original = ctx.client("glue", region=deployed).get_job(JobName=src)["Job"]
    g_expected = ctx.client("glue", region=expected)
    copy_name = f"{tok}-RoleReport-copy"
    g_expected.create_job(
        Name=copy_name, Role=original["Role"], GlueVersion=original["GlueVersion"],
        Command=original["Command"], DefaultArguments=original["DefaultArguments"],
        MaxRetries=original["MaxRetries"], Timeout=original["Timeout"])

    def _net() -> None:
        try:
            g_expected.delete_job(JobName=copy_name)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"glue job {copy_name} in {expected}: {exc}") from exc

    ctx.on_cleanup(_net)

    copy = g_expected.get_job(JobName=copy_name)["Job"]
    assert copy["Command"] == original["Command"], (
        f"the copy's Command {copy['Command']!r} differs from the original's {original['Command']!r}"
    )
    refs = {_split_s3_uri(copy["Command"]["ScriptLocation"])[0],
            _split_s3_uri(copy["DefaultArguments"]["--TempDir"])[0]}
    assert refs == {bucket}, f"the copy references buckets {sorted(refs)!r}, expected [{bucket!r}]"
    located = _bucket_region(ctx.client("s3", region=expected), bucket)
    assert located == deployed and located != expected, (
        f"the copy in {expected} reads a bucket GetBucketLocation places in {located!r}; "
        f"expected {deployed!r} — recreating the job alone does not move its data"
    )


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
