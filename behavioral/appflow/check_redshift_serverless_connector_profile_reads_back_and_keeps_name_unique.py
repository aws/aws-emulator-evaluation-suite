"""redshift-serverless-connector-profile-reads-back-and-keeps-name-unique."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redshift-serverless-connector-profile-reads-back-and-keeps-name-unique"
GROUP = "connector-profile"
SERVICES = ["appflow"]

_DATABASE = "flowdb"
_PROVISION_WAIT_S = 900.0
_TEARDOWN_WAIT_S = 420.0
_TAG = "sim2real"


def _wait_budget(ctx, cap_s: float) -> float:
    """A wait bounded by the check's remaining time, with a floor so a slow start still waits."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(60.0, min(cap_s, left - 60.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _three_zones(ec2) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(zones) >= 3, f"a workgroup needs three available zones, found {zones!r}"
    return zones[:3]


def _workgroup_status(rss, name: str) -> str | None:
    """The workgroup's status, or None once Redshift Serverless no longer knows it."""
    try:
        return rss.get_workgroup(workgroupName=name)["workgroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _namespace_status(rss, name: str) -> str | None:
    try:
        return rss.get_namespace(namespaceName=name)["namespace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value once ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(2.0, delay * 2)


def _network_free(rss, workgroup: str) -> None:
    """Raise, keeping the network, while the workgroup placed in it still exists."""
    status = _workgroup_status(rss, workgroup)
    if status is not None:
        raise AssertionError(f"workgroup {workgroup} still {status!r}; its network is kept")


def _drop_workgroup(rss, name: str) -> None:
    """Let a creating workgroup settle, delete it, and wait until it reads not found."""
    status = _poll(lambda: _workgroup_status(rss, name),
                   lambda s: s in (None, "AVAILABLE", "DELETING"),
                   f"workgroup {name} before delete", _TEARDOWN_WAIT_S)
    if status == "AVAILABLE":
        _teardown(lambda: rss.delete_workgroup(workgroupName=name), "ResourceNotFoundException")()
    _poll(lambda: _workgroup_status(rss, name), lambda s: s is None,
          f"workgroup {name} delete", _TEARDOWN_WAIT_S)


def _drop_namespace(rss, name: str) -> None:
    status = _poll(lambda: _namespace_status(rss, name),
                   lambda s: s in (None, "AVAILABLE", "DELETING"),
                   f"namespace {name} before delete", _TEARDOWN_WAIT_S)
    if status == "AVAILABLE":
        _teardown(lambda: rss.delete_namespace(namespaceName=name), "ResourceNotFoundException")()
    _poll(lambda: _namespace_status(rss, name), lambda s: s is None,
          f"namespace {name} delete", _TEARDOWN_WAIT_S)


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _role(ctx, iam, prefix: str, service: str, statements: list) -> tuple[str, str]:
    """A role ``service`` may assume, holding one inline policy of ``statements``."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": _TAG, "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{name}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}")
    iam.put_role_policy(RoleName=name, PolicyName="access", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    return name, arn


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _staging_bucket(ctx, s3) -> str:
    """A bucket AppFlow may stage Redshift loads in, granted to appflow.amazonaws.com only."""
    bucket = ctx.unique_name("sim2real-afrs-stage-")
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    kw = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": _TAG, "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket", "s3:GetBucketAcl",
                       "s3:PutObjectAcl", "s3:AbortMultipartUpload"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    return bucket


def _warehouse(ctx) -> dict:
    """A Redshift Serverless workgroup in a network of its own, with S3 and Data API roles."""
    ec2, iam, s3 = ctx.client("ec2"), ctx.client("iam"), ctx.client("s3")
    rss = ctx.client("redshift-serverless")
    names = {"namespace": ctx.unique_name("sim2real-afrs-ns-"),
             "workgroup": ctx.unique_name("sim2real-afrs-wg-")}
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": _TAG, "Value": CHECK},
                                             {"Key": "Name", "Value": names["workgroup"]}]}]
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: (_network_free(rss, names["workgroup"]),
                            _teardown(lambda: ec2.delete_vpc(VpcId=vpc),
                                      "InvalidVpcID.NotFound")()))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned {vpc!r}"
    subnets = []
    for i, zone in enumerate(_three_zones(ec2)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.61.{i + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": _TAG, "Value": CHECK}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: (_network_free(rss, names["workgroup"]),
                                      _teardown(lambda: ec2.delete_subnet(SubnetId=s),
                                                "InvalidSubnetID.NotFound")()))
        assert re.fullmatch(r"subnet-[0-9a-f]+", sid), f"CreateSubnet returned {sid!r}"
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=names["workgroup"], Description="sim2real workgroup, no ingress", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": _TAG, "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: (_network_free(rss, names["workgroup"]),
                            _teardown(lambda: ec2.delete_security_group(GroupId=sg),
                                      "InvalidGroup.NotFound")()))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), f"CreateSecurityGroup returned {sg!r}"

    bucket = _staging_bucket(ctx, s3)
    _, s3_role = _role(ctx, iam, "sim2real-afrs-s3-", "redshift.amazonaws.com", [{
        "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"],
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])
    wg_arn = f"arn:aws:redshift-serverless:{ctx.region}:{ctx.account}:workgroup/*"
    api_name, api_role = _role(ctx, iam, "sim2real-afrs-api-", "appflow.amazonaws.com", [
        {"Effect": "Allow",
         "Action": ["redshift-data:ExecuteStatement", "redshift-data:BatchExecuteStatement",
                    "redshift-serverless:GetCredentials"],
         "Resource": wg_arn},
        {"Effect": "Allow",
         "Action": ["redshift-data:DescribeStatement", "redshift-data:GetStatementResult"],
         "Resource": "*"},
    ])

    tag_list = [{"key": _TAG, "value": CHECK}]
    rss.create_namespace(namespaceName=names["namespace"], dbName=_DATABASE,
                         iamRoles=[s3_role], tags=tag_list)
    ctx.on_cleanup(lambda: _drop_namespace(rss, names["namespace"]))
    rss.create_workgroup(workgroupName=names["workgroup"], namespaceName=names["namespace"],
                         baseCapacity=4, subnetIds=subnets, securityGroupIds=[sg],
                         publiclyAccessible=False, tags=tag_list)
    ctx.on_cleanup(lambda: _drop_workgroup(rss, names["workgroup"]))
    _poll(lambda: _workgroup_status(rss, names["workgroup"]), lambda s: s == "AVAILABLE",
          f"workgroup {names['workgroup']} create", _wait_budget(ctx, _PROVISION_WAIT_S))
    _poll(lambda: _namespace_status(rss, names["namespace"]), lambda s: s == "AVAILABLE",
          f"namespace {names['namespace']} create", _wait_budget(ctx, _PROVISION_WAIT_S))
    return {**names, "bucket": bucket, "s3_role": s3_role, "api_role": api_role,
            "api_role_name": api_name}


def _profile_config(w: dict) -> dict:
    return {"connectorProfileProperties": {"Redshift": {
        "bucketName": w["bucket"], "bucketPrefix": "staging", "roleArn": w["s3_role"],
        "dataApiRoleArn": w["api_role"], "isRedshiftServerless": True,
        "workgroupName": w["workgroup"], "databaseName": _DATABASE}}}


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                err.get("Message", ""))
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _profiles_of_type(af, connector_type: str) -> list[dict]:
    found, kw = [], {"connectorType": connector_type}
    while True:
        page = af.describe_connector_profiles(**kw)
        found += page["connectorProfileDetails"]
        if not page.get("nextToken"):
            return found
        kw["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A Redshift Serverless profile created over the Data API reads back by name and by type.

    A second create under the same name is refused with ConflictException (409) and changes nothing.
    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/redshift.html
    """
    af = ctx.client("appflow")
    w = _warehouse(ctx)
    name = ctx.unique_name("sim2real-afrs-profile-")
    created = af.create_connector_profile(
        connectorProfileName=name, connectorType="Redshift", connectionMode="Public",
        connectorProfileConfig=_profile_config(w))
    ctx.on_cleanup(_teardown(lambda: af.delete_connector_profile(
        connectorProfileName=name, forceDelete=True), "ResourceNotFoundException"))
    status = created["ResponseMetadata"]["HTTPStatusCode"]
    arn = created.get("connectorProfileArn", "")
    assert status == 200, f"CreateConnectorProfile answered HTTP {status}, expected 200"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:appflow:{ctx.region}:{ctx.account}:connectorprofile/{name}", arn
    ), f"connectorProfileArn has an unexpected shape: {arn!r}"

    by_name = af.describe_connector_profiles(connectorProfileNames=[name])
    listed = by_name["connectorProfileDetails"]
    assert len(listed) == 1, f"DescribeConnectorProfiles by name listed {len(listed)} profiles"
    got = listed[0]
    head = (got.get("connectorProfileName"), got.get("connectorProfileArn"),
            got.get("connectorType"), got.get("connectionMode"))
    assert head == (name, arn, "Redshift", "Public"), (
        f"profile reads (name, arn, type, mode) {head!r}")
    props = got.get("connectorProfileProperties", {}).get("Redshift", {})
    sent = _profile_config(w)["connectorProfileProperties"]["Redshift"]
    echoed = {k: props.get(k) for k in sent}
    assert echoed == sent, f"Redshift properties read back {echoed!r}, sent {sent!r}"

    # The duplicate carries a different bucketPrefix, so an overwrite would read back.
    other = _profile_config(w)
    other["connectorProfileProperties"]["Redshift"]["bucketPrefix"] = "replaced"
    refused = _refusal(lambda: af.create_connector_profile(
        connectorProfileName=name, connectorType="Redshift", connectionMode="Public",
        connectorProfileConfig=other))
    want = ("ConflictException", 409,
            "Conflict executing request: Connector profile already exists.")
    assert refused == want, f"a second create under the same name gave {refused!r}"

    still = af.describe_connector_profiles(connectorProfileNames=[name])["connectorProfileDetails"]
    assert [(p["connectorProfileName"], p["connectorProfileArn"]) for p in still] == [(name, arn)], (
        f"after the refused create the name lists {len(still)} profile(s): {still!r}")
    kept = still[0]
    kept_props = kept.get("connectorProfileProperties", {}).get("Redshift", {})
    after = ({k: kept_props.get(k) for k in sent}, kept.get("connectorType"),
             kept.get("connectionMode"))
    assert after == (sent, "Redshift", "Public"), (
        f"after the refused create the profile reads {after!r}, first created with {sent!r}")

    typed = [p for p in _profiles_of_type(af, "Redshift") if p["connectorProfileName"] == name]
    assert [(p["connectorProfileArn"], p["connectorType"]) for p in typed] == [(arn, "Redshift")], (
        f"DescribeConnectorProfiles(connectorType=Redshift) lists the profile as {typed!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
