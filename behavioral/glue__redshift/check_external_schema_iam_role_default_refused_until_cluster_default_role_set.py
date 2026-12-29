"""external-schema-iam-role-default-refused-until-cluster-default-role-set."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "external-schema-iam-role-default-refused-until-cluster-default-role-set"
GROUP = "spectrum"
SERVICES = ["glue", "redshift"]

_NODE_CHOICES = ("ra3.large", "ra3.xlplus")
_ROWS = [(1, "alpha"), (2, "beta"), (3, "gamma")]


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


def _left(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 1800.0 if left is None else left
    return max(5.0, min(cap, left - 60.0))


def _wait(read, done, budget_s: float, what: str):
    """Poll ``read`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _retry_dependency(fn, gone: str) -> None:
    """Delete, waiting out DependencyViolation while released interfaces drain (10 attempts)."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _network(ctx, ec2, rs, node_type: str) -> tuple[str, list[str], str]:
    """A VPC of the check's own with two subnets in zones offering ``node_type``, and a group."""
    label = [{"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": label}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    zones = _zones(ec2, rs, node_type)
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.71.{i + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=sid: _retry_dependency(
            lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sid), f"CreateSubnet returned SubnetId {sid!r}"
        subnets.append(sid)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real cluster group",
        VpcId=vpc, TagSpecifications=[{"ResourceType": "security-group", "Tags": label}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg), f"CreateSecurityGroup returned GroupId {sg!r}"
    return vpc, subnets, sg


def _zones(ec2, rs, node_type: str) -> list[str]:
    offered = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=node_type):
        for opt in page["OrderableClusterOptions"]:
            if opt.get("ClusterType") == "single-node":
                offered |= {z["Name"] for z in opt.get("AvailabilityZones", [])}
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(usable) >= 2, f"fewer than two available zones offer {node_type!r}: {usable!r}"
    return usable


def _node_type(rs) -> str:
    for choice in _NODE_CHOICES:
        pages = rs.get_paginator("describe_orderable_cluster_options").paginate(NodeType=choice)
        if any(o.get("ClusterType") == "single-node"
               for p in pages for o in p["OrderableClusterOptions"]):
            return choice
    raise AssertionError(f"none of {_NODE_CHOICES!r} is orderable as a single node here")


def _cluster(rs, cid: str) -> dict:
    return rs.describe_clusters(ClusterIdentifier=cid)["Clusters"][0]


def _delete_cluster(rs, cid: str, budget_s: float) -> None:
    """Delete the cluster without a final snapshot and wait until DescribeClusters 404s."""
    try:
        rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "ClusterNotFound":
            return
        if code != "InvalidClusterState":
            raise
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = _cluster(rs, cid)["ClusterStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ClusterNotFound":
                return
            raise
        if status == "available":
            rs.delete_cluster(ClusterIdentifier=cid, SkipFinalClusterSnapshot=True)
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {status!r} after {budget_s:.0f}s of deletion")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _sql(ctx, data, cid: str, user: str, sql: str) -> dict:
    """Run one statement through the Data API and return its terminal DescribeStatement."""
    sid = data.execute_statement(
        ClusterIdentifier=cid, Database="dev", DbUser=user, Sql=sql)["Id"]
    return _wait(
        lambda: data.describe_statement(Id=sid),
        lambda d: d["Status"] in ("FINISHED", "FAILED", "ABORTED"),
        _left(ctx, 300.0), f"statement {sql[:40]!r} terminal",
    )


def _rows(data, sid: str) -> list[tuple]:
    out, token = [], None
    while True:
        page = data.get_statement_result(Id=sid, **({"NextToken": token} if token else {}))
        for rec in page["Records"]:
            out.append(tuple(next(iter(col.values())) for col in rec))
        token = page.get("NextToken")
        if not token:
            return out


def _schema_count(ctx, data, cid: str, user: str, schema: str) -> int:
    d = _sql(ctx, data, cid, user,
             f"SELECT count(*) FROM svv_external_schemas WHERE schemaname = '{schema}'")
    assert d["Status"] == "FINISHED", f"catalog read did not finish: {d.get('Error')!r}"
    return int(_rows(data, d["Id"])[0][0])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CREATE EXTERNAL SCHEMA with IAM_ROLE default fails on a cluster with no default role; once
    ModifyClusterIamRoles sets DefaultIamRoleArn the same statement succeeds and reads Glue rows.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/default-iam-role.html
    """
    ec2, rs, glue = ctx.client("ec2"), ctx.client("redshift"), ctx.client("glue")
    iam, s3, data = ctx.client("iam"), ctx.client("s3"), ctx.client("redshift-data")
    suffix = secrets.token_hex(4)

    bucket = ctx.unique_name("sim2real-xsvc-spec-").lower()
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = "".join(f"{i},{label}\n" for i, label in _ROWS).encode()
    s3.put_object(Bucket=bucket, Key="rows/part-0.csv", Body=body)
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="rows/part-0.csv"), "NoSuchKey"))

    database = f"sim2real_redshift_{suffix}"
    table = "tally"
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {
            "Columns": [{"Name": "id", "Type": "int"}, {"Name": "label", "Type": "string"}],
            "Location": f"s3://{bucket}/rows/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                "Parameters": {"field.delim": ","},
            },
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name=table),
                             "EntityNotFoundException"))

    role_name = ctx.unique_name("sim2real-xsvc-spec-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "redshift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"CreateRole returned Arn {role_arn!r}")
    part = role_arn.split(":")[1]
    catalog = f"arn:{part}:glue:{ctx.region}:{ctx.account}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
                    "glue:GetPartition", "glue:GetPartitions", "glue:BatchGetPartition"],
         "Resource": [f"{catalog}:catalog", f"{catalog}:database/{database}",
                      f"{catalog}:table/{database}/*"]},
        {"Effect": "Allow", "Action": ["s3:GetObject"],
         "Resource": f"arn:{part}:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
         "Resource": f"arn:{part}:s3:::{bucket}"},
    ]}
    iam.put_role_policy(RoleName=role_name, PolicyName="catalog-read",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="catalog-read"),
        "NoSuchEntity"))

    node_type = _node_type(rs)
    vpc, subnets, sg = _network(ctx, ec2, rs, node_type)
    group = ctx.unique_name("sim2real-xsvc-sng-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=group, Description="sim2real spectrum check",
        SubnetIds=subnets, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=group),
        "ClusterSubnetGroupNotFoundFault"))

    cid = ctx.unique_name("sim2real-xsvc-rs-").lower()[:63]
    admin_user = "spec_admin"
    secret = f"Q{secrets.token_hex(12)}z7"
    rs.create_cluster(
        ClusterIdentifier=cid, ClusterType="single-node", NodeType=node_type, DBName="dev",
        MasterUsername=admin_user, MasterUserPassword=secret,
        ClusterSubnetGroupName=group, VpcSecurityGroupIds=[sg], PubliclyAccessible=False,
        IamRoles=[role_arn], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_cluster(rs, cid, _left(ctx, 1200.0)))

    up = _wait(lambda: _cluster(rs, cid), lambda c: c["ClusterStatus"] == "available",
               _left(ctx, 1200.0), "cluster available")
    assert up.get("DefaultIamRoleArn") is None, (
        f"a cluster created without a default role reports one: {up.get('DefaultIamRoleArn')!r}")
    assert [r["IamRoleArn"] for r in up["IamRoles"]] == [role_arn], (
        f"cluster roles are {[r['IamRoleArn'] for r in up['IamRoles']]!r}, expected only its own")
    assert up["VpcId"] == vpc, f"cluster VpcId {up['VpcId']!r} is not the check's VPC"

    schema = f"spec_{suffix}"
    ddl = (f"CREATE EXTERNAL SCHEMA {schema} FROM DATA CATALOG DATABASE '{database}' "
           f"IAM_ROLE default")
    refused = _sql(ctx, data, cid, admin_user, ddl)
    headline = (refused.get("Error") or "").split("\n", 1)[0]
    assert (refused["Status"], headline) == (
        "FAILED", "ERROR: Cannot find default IAM role on this cluster"), (
        f"IAM_ROLE default with no default role gave {refused['Status']!r} / {headline!r}")
    assert _schema_count(ctx, data, cid, admin_user, schema) == 0, (
        "the refused CREATE EXTERNAL SCHEMA still left the schema in svv_external_schemas")

    changed = rs.modify_cluster_iam_roles(ClusterIdentifier=cid, DefaultIamRoleArn=role_arn)
    assert changed["Cluster"]["ClusterIdentifier"] == cid, changed["Cluster"]["ClusterIdentifier"]
    settled = _wait(
        lambda: _cluster(rs, cid),
        lambda c: c["ClusterStatus"] == "available" and c.get("DefaultIamRoleArn") == role_arn
        and all(r["ApplyStatus"] == "in-sync" for r in c["IamRoles"]),
        _left(ctx, 600.0), "default role in-sync",
    )
    assert settled["DefaultIamRoleArn"] == role_arn, settled.get("DefaultIamRoleArn")

    made = _sql(ctx, data, cid, admin_user, ddl)
    assert made["Status"] == "FINISHED", (
        f"the same CREATE EXTERNAL SCHEMA after setting the default role gave "
        f"{made['Status']!r} / {made.get('Error')!r}")
    assert _schema_count(ctx, data, cid, admin_user, schema) == 1, (
        "svv_external_schemas does not list the schema created through the default role")
    read = _sql(ctx, data, cid, admin_user,
                f"SELECT id, label FROM {schema}.{table} ORDER BY id")
    assert read["Status"] == "FINISHED", f"Glue table read failed: {read.get('Error')!r}"
    got = [(int(i), str(label)) for i, label in _rows(data, read["Id"])]
    assert got == _ROWS, f"rows read through the Glue table were {got!r}, expected {_ROWS!r}"

    _delete_cluster(rs, cid, _left(ctx, 1200.0))
    try:
        _cluster(rs, cid)
        raise AssertionError("DescribeClusters still answers for the deleted cluster")
    except ClientError as exc:
        err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert err == ("ClusterNotFound", f"Cluster {cid} not found."), f"after delete got {err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
