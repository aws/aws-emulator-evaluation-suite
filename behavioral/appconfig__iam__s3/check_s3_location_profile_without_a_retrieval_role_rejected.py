"""s3-location-profile-without-a-retrieval-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-location-profile-without-a-retrieval-role-rejected"
GROUP = "retrieval-role"
SERVICES = ["appconfig", "iam", "s3"]

_ID = r"[a-z0-9]{4,7}"
_STAMP = {"sim2real": "appconfig-s3-retrieval-role"}


def _tolerate(fn, *gone):
    """A delete that returns on its resource's not-found codes and raises on anything else."""

    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted: {answer!r}")


def _empty_bucket(s3, bucket):
    """Delete every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role, policy):
    iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _profile_names(ac, app_id):
    return {p["Name"] for page in ac.get_paginator("list_configuration_profiles").paginate(
        ApplicationId=app_id) for p in page["Items"]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateConfigurationProfile refuses an s3:// location with no RetrievalRoleArn with a
    BadRequestException, and accepts the same location once a role AppConfig can assume to read
    the object is named.
    """
    ac = ctx.client("appconfig")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-acrole-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_tolerate(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "acrole"}]})
    # AppConfig reads an S3 configuration by object version, so the bucket is versioned.
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    key = "settings/app.json"
    s3.put_object(Bucket=bucket, Key=key, Body=b'{"limit": 5}', ContentType="application/json")
    location = f"s3://{bucket}/{key}"

    app_id = ac.create_application(Name=ctx.unique_name("sim2real-xsvc-acrole-app-"),
                                   Tags=_STAMP)["Id"]
    ctx.on_cleanup(_tolerate(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_ID, app_id), f"application id {app_id!r} is not an AppConfig id"

    refused_name = ctx.unique_name("sim2real-xsvc-acrole-norole-")
    got = _refusal(lambda: ac.create_configuration_profile(
        ApplicationId=app_id, Name=refused_name, LocationUri=location, Type="AWS.Freeform",
        Tags=_STAMP))
    expected = ("BadRequestException",
                "1 validation error detected: Value null at 'retrievalRoleArn' failed to satisfy "
                "constraint: Member must not be null if the request has the following uri: "
                f"{location}")
    assert got == expected, f"no-role refusal was {got!r}, expected {expected!r}"

    names = _profile_names(ac, app_id)
    assert refused_name not in names, f"the refused profile exists anyway: {sorted(names)!r}"

    role = ctx.unique_name("sim2real-xsvc-acrole-role-")
    role_arn = iam.create_role(
        RoleName=role, Tags=[{"Key": "sim2real", "Value": "acrole"}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appconfig.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: _drop_role(iam, role, "read-object"), "NoSuchEntity"))
    role_shape = re.fullmatch(rf"arn:(aws[a-z-]*):iam::{ctx.account}:role/{re.escape(role)}", role_arn)
    assert role_shape, f"role ARN {role_arn!r} does not name the account and the role"
    s3_arn = f"arn:{role_shape.group(1)}:s3:::{bucket}"
    iam.put_role_policy(RoleName=role, PolicyName="read-object", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"{s3_arn}/{key}"},
            {"Effect": "Allow", "Resource": s3_arn,
             "Action": ["s3:GetBucketLocation", "s3:GetBucketVersioning", "s3:ListBucket",
                        "s3:ListBucketVersions"]},
            {"Effect": "Allow", "Action": "s3:ListAllMyBuckets", "Resource": "*"}]}))

    accepted_name = ctx.unique_name("sim2real-xsvc-acrole-withrole-")
    made = None
    for attempt in range(10):
        try:
            made = ac.create_configuration_profile(
                ApplicationId=app_id, Name=accepted_name, LocationUri=location,
                RetrievalRoleArn=role_arn, Type="AWS.Freeform", Tags=_STAMP)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role, its credentials and its policy reach AppConfig after a propagation delay.
            pending = any(t in err["Message"] for t in (
                "assume role", "not authorized", "Error Code: InvalidAccessKeyId"))
            if err["Code"] != "BadRequestException" or not pending:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert made is not None, "the profile naming a fresh retrieval role was never accepted"
    ctx.on_cleanup(_tolerate(lambda: ac.delete_configuration_profile(
        ApplicationId=app_id, ConfigurationProfileId=made["Id"], DeletionProtectionCheck="BYPASS"),
        "ResourceNotFoundException"))
    assert re.fullmatch(_ID, made["Id"]), f"profile id {made['Id']!r} is not an AppConfig id"

    read = ac.get_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=made["Id"])
    assert (read["LocationUri"], read["RetrievalRoleArn"]) == (location, role_arn), (
        f"profile read back {(read['LocationUri'], read.get('RetrievalRoleArn'))!r}")
    names = _profile_names(ac, app_id)
    assert accepted_name in names and refused_name not in names, (
        f"profiles under the application are {sorted(names)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
