"""delete-redshift-connector-profile-in-use-by-flow-rejected-until-forced."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-redshift-connector-profile-in-use-by-flow-rejected-until-forced"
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
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: (_network_free(rss, names["workgroup"]),
                            _teardown(lambda: ec2.delete_vpc(VpcId=vpc),
                                      "InvalidVpcID.NotFound")()))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc), f"CreateVpc returned {vpc!r}"
    subnets = []
    for i, zone in enumerate(_three_zones(ec2)):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.62.{i + 1}.0/24", AvailabilityZone=zone,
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


def _sql(ctx, rsd, workgroup: str, sql: str) -> None:
    """Run one statement on the workgroup through the Data API and require it to finish."""
    sid = rsd.execute_statement(WorkgroupName=workgroup, Database=_DATABASE, Sql=sql)["Id"]
    done = _poll(lambda: rsd.describe_statement(Id=sid),
                 lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
                 f"statement {sql!r}", _wait_budget(ctx, 300.0))
    assert done["Status"] == "FINISHED", (
        f"statement {sql!r} ended {done['Status']!r}: {done.get('Error')!r}")


def _source_bucket(ctx, s3) -> str:
    """A bucket holding one CSV file, readable by appflow.amazonaws.com in this account only."""
    bucket = ctx.unique_name("sim2real-afrs-src-")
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
            "Action": ["s3:ListBucket", "s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    s3.put_object(Bucket=bucket, Key="rows/part-1.csv", Body=b"item_id,label\n1,alpha\n2,beta\n")
    return bucket


def _tasks() -> list[dict]:
    fields = ["item_id", "label"]
    tasks = [{"taskType": "Filter", "sourceFields": fields,
              "connectorOperator": {"S3": "PROJECTION"}}]
    for field in fields:
        tasks.append({"taskType": "Map", "sourceFields": [field], "destinationField": field,
                      "connectorOperator": {"S3": "NO_OP"},
                      "taskProperties": {"SOURCE_DATA_TYPE": "string",
                                         "DESTINATION_DATA_TYPE": "varchar"}})
    return tasks


def _listed(af, name: str) -> list[dict]:
    return af.describe_connector_profiles(connectorProfileNames=[name])["connectorProfileDetails"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Redshift profile a flow writes to cannot be deleted without forceDelete (409 Conflict).

    The refused delete leaves the profile and the flow in place; forceDelete then removes the profile.
    Reference: https://docs.aws.amazon.com/appflow/1.0/APIReference/API_DeleteConnectorProfile.html
    """
    af, s3 = ctx.client("appflow"), ctx.client("s3")
    rsd = ctx.client("redshift-data")
    w = _warehouse(ctx)
    profile = ctx.unique_name("sim2real-afrs-profile-")
    created = af.create_connector_profile(
        connectorProfileName=profile, connectorType="Redshift", connectionMode="Public",
        connectorProfileConfig=_profile_config(w))
    ctx.on_cleanup(_teardown(lambda: af.delete_connector_profile(
        connectorProfileName=profile, forceDelete=True), "ResourceNotFoundException"))
    profile_arn = created["connectorProfileArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:appflow:{ctx.region}:{ctx.account}:connectorprofile/{profile}",
        profile_arn), f"connectorProfileArn has an unexpected shape: {profile_arn!r}"

    _sql(ctx, rsd, w["workgroup"],
         "CREATE TABLE public.flow_rows (item_id VARCHAR(16), label VARCHAR(64))")
    _sql(ctx, rsd, w["workgroup"],
         f'GRANT ALL ON TABLE public.flow_rows TO "IAMR:{w["api_role_name"]}"')
    source = _source_bucket(ctx, s3)

    flow = ctx.unique_name("sim2real-afrs-flow-")
    made = af.create_flow(
        flowName=flow, triggerConfig={"triggerType": "OnDemand"},
        sourceFlowConfig={"connectorType": "S3", "sourceConnectorProperties": {"S3": {
            "bucketName": source, "bucketPrefix": "rows",
            "s3InputFormatConfig": {"s3InputFileType": "CSV"}}}},
        destinationFlowConfigList=[{
            "connectorType": "Redshift", "connectorProfileName": profile,
            "destinationConnectorProperties": {"Redshift": {
                "object": "public.flow_rows", "intermediateBucketName": w["bucket"],
                "bucketPrefix": "flow"}}}],
        tasks=_tasks(), tags={_TAG: CHECK})
    ctx.on_cleanup(_teardown(lambda: af.delete_flow(flowName=flow, forceDelete=True),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:appflow:{ctx.region}:{ctx.account}:flow/{flow}",
                        made["flowArn"]), f"flowArn has an unexpected shape: {made['flowArn']!r}"
    destinations = [d.get("connectorProfileName") for d in
                    af.describe_flow(flowName=flow)["destinationFlowConfigList"]]
    assert destinations == [profile], f"the flow writes through profiles {destinations!r}"

    refused = _refusal(lambda: af.delete_connector_profile(connectorProfileName=profile))
    # The message echoes the profile and flow names; they are masked and the template graded.
    masked = refused[2].replace(profile, "<profile>").replace(flow, "<flow>")
    want = ("ConflictException", 409, (
        "Conflict executing request: Connector profile: <profile> is associated with one or "
        "more flows. If you still want to delete it, then make delete request with forceDelete "
        "flag as true. Some of the associated flows are: [<flow>]"))
    assert (refused[0], refused[1], masked) == want, (
        f"deleting the profile a flow uses gave {refused!r}")
    kept = [(p["connectorProfileName"], p["connectorProfileArn"]) for p in _listed(af, profile)]
    assert kept == [(profile, profile_arn)], f"after the refused delete the profile lists {kept!r}"
    flow_status = af.describe_flow(flowName=flow)["flowStatus"]
    assert flow_status == "Active", f"after the refused delete the flow reads {flow_status!r}"

    forced = af.delete_connector_profile(connectorProfileName=profile, forceDelete=True)
    status = forced["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"DeleteConnectorProfile with forceDelete answered HTTP {status}"
    gone = _poll(lambda: _listed(af, profile), lambda found: found == [],
                 f"profile {profile} after forceDelete", _wait_budget(ctx, 120.0))
    assert gone == [], f"the force-deleted profile still lists: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
