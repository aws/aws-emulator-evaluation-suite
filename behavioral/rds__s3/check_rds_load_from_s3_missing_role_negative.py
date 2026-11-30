"""rds-load-from-s3-missing-role-negative."""

from __future__ import annotations

import json
import secrets
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-load-from-s3-missing-role-negative"
GROUP = "overly-permissive"
SERVICES = ["rds", "s3"]


@tags(
    "axis:rejection",
    "cap:c2",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:native",
    "net:private",
    "plane:data",
)
def run(ctx) -> None:
    """An Aurora MySQL cluster with no s3Import role cannot run LOAD DATA FROM S3, and
    AddRoleToDBCluster rejects FeatureName s3Import while a Bedrock association still succeeds,
    isolating the rejection to s3Import rather than broken IAM/RDS wiring."""
    import pymysql

    bucket = _create_bucket(ctx)
    csv_key = "import-data/rows.csv"
    csv_body = "1,alice\n2,bob\n"
    ctx.client("s3").put_object(Bucket=bucket, Key=csv_key, Body=csv_body.encode())

    role_arn = _create_import_role(ctx, bucket)
    probe_role_arn = _create_bare_rds_role(ctx)
    vpc_id, subnet_ids, sg_id = _open_default_vpc_mysql_ingress(ctx)
    subnet_group = _create_subnet_group(ctx, subnet_ids)
    # Cluster parameter group is created WITHOUT aws_default_s3_role/aurora_load_from_s3_role set,
    # and the role is NOT associated yet -> no S3 import capability at all.
    param_group = _create_cluster_param_group(ctx)
    cluster_id, endpoint, port, master_user, master_password = _create_aurora_cluster(
        ctx, subnet_group, sg_id, param_group
    )
    endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))

    s3_uri = f"s3://{bucket}/{csv_key}"
    load_sql = (
        f"LOAD DATA FROM S3 '{s3_uri}' INTO TABLE sim2real_import.rows_tbl "
        "FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n' (id, name)"
    )

    conn = _connect(endpoint_dial, port_dial, master_user, master_password)
    try:
        with conn.cursor() as cur:
            cur.execute("CREATE DATABASE IF NOT EXISTS sim2real_import")
            cur.execute(
                "CREATE TABLE sim2real_import.rows_tbl (id INT PRIMARY KEY, name VARCHAR(64))"
            )
            conn.commit()

            raised_err = None
            try:
                cur.execute(load_sql)
                conn.commit()
            except pymysql.err.Error as err:
                raised_err = err
            assert raised_err is not None, (
                "LOAD DATA FROM S3 unexpectedly succeeded with no s3Import role associated"
            )

            cur.execute("SELECT COUNT(*) FROM sim2real_import.rows_tbl")
            (count_before,) = cur.fetchone()
            assert count_before == 0, (
                f"no rows should have been loaded without an associated role "
                f"(load raised {raised_err!r}), got count={count_before}"
            )
    finally:
        conn.close()

    rds = ctx.client("rds")

    # Positive control: the SAME cluster accepts role association for a feature name this
    # engine version actually supports (Bedrock is the only one on every currently available
    # aurora-mysql version) -- proves add_role_to_db_cluster and this cluster's wiring are
    # healthy in general, so the s3Import rejection below is not "everything is denied". A
    # SEPARATE role is used here: AddRoleToDBCluster rejects re-associating the same role ARN
    # twice (DBClusterRoleAlreadyExists) regardless of feature name, which would otherwise mask
    # the s3Import-specific rejection this check exists to prove.
    rds.add_role_to_db_cluster(
        DBClusterIdentifier=cluster_id, RoleArn=probe_role_arn, FeatureName="Bedrock"
    )
    ctx.on_cleanup(
        lambda: rds.remove_role_from_db_cluster(
            DBClusterIdentifier=cluster_id,
            RoleArn=probe_role_arn,
            FeatureName="Bedrock",
        )
    )
    _wait_for(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][
            0
        ],
        lambda c: any(
            r["RoleArn"] == probe_role_arn
            and r["FeatureName"] == "Bedrock"
            and r["Status"] == "ACTIVE"
            for r in c.get("AssociatedRoles", [])
        ),
        timeout_s=180,
        interval_s=10,
        desc=f"Bedrock role association ACTIVE on {cluster_id}",
    )

    # The specific, deterministic refusal: s3Import is not a valid feature name for this (or
    # any currently available) Aurora MySQL engine version -- this is what real AWS says today.
    try:
        rds.add_role_to_db_cluster(
            DBClusterIdentifier=cluster_id, RoleArn=role_arn, FeatureName="s3Import"
        )
    except ClientError as err:
        code = err.response["Error"]["Code"]
        message = err.response["Error"]["Message"]
        assert code == "InvalidParameterValue", (
            f"expected InvalidParameterValue, got {code}: {message}"
        )
        expected = "The feature name s3Import is not valid for the engine Aurora MySQL."
        assert message == expected, f"expected message {expected!r}, got {message!r}"
    else:
        raise AssertionError(
            "AddRoleToDBCluster(FeatureName='s3Import') unexpectedly succeeded; "
            "AWS may have restored the feature -- if so this check needs re-auditing"
        )


def _wait_for(probe, predicate, timeout_s, interval_s, desc):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {desc}; last-seen={last!r}")


def _gen_password() -> str:
    return "Aa1!" + secrets.token_urlsafe(12)


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-aur-norole-").lower().replace("_", "-")
    kwargs: dict[str, Any] = {"Bucket": name}
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint;
    # this is a fixed S3 API quirk, not a region pin on the resource under test.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket):
    s3 = ctx.client("s3")
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    s3.delete_bucket(Bucket=bucket)


def _create_import_role(ctx, bucket_name) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-aur-norole-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "rds.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="s3-import-access",
        PolicyDocument=json.dumps(policy_doc),
    )
    return role_arn


def _create_bare_rds_role(ctx) -> str:
    """A second, distinct role assumable by rds.amazonaws.com, used only to prove role
    association itself works on this cluster (the Bedrock positive control) -- kept separate
    from the S3-import role so associating it never collides with the s3Import assertion."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-aur-norole-probe-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "rds.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    return role["Role"]["Arn"]


def _delete_role(ctx, role_name):
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role_name)


def _open_default_vpc_mysql_ingress(ctx):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])[
        "Vpcs"
    ]
    if not vpcs:
        raise AssertionError(
            "no shared network VPC found in this account/region; a native LOAD DATA FROM S3 "
            "round-trip needs an Aurora instance in the run's shared network"
        )
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "subnet-id", "Values": ctx.network().private_subnet_ids}])[
        "Subnets"
    ]
    if len(subnets) < 2:
        raise AssertionError(
            "shared network VPC has fewer than 2 private subnets; Aurora requires >= 2 AZs"
        )
    subnet_ids = [s["SubnetId"] for s in subnets[:3]]
    sg_id = _own_ingress_sg(ctx, ec2, vpc_id, 3306)
    return vpc_id, subnet_ids, sg_id


def _create_subnet_group(ctx, subnet_ids) -> str:
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-aur-norole-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real aurora s3-import missing-role negative test",
        SubnetIds=subnet_ids,
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name))
    return name


def _create_cluster_param_group(ctx) -> str:
    rds = ctx.client("rds")
    versions = rds.describe_db_engine_versions(Engine="aurora-mysql", DefaultOnly=True)[
        "DBEngineVersions"
    ]
    family = versions[0]["DBParameterGroupFamily"]
    name = ctx.unique_name("sim2real-aur-norole-pg-")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name,
        DBParameterGroupFamily=family,
        Description="sim2real aurora s3-import missing-role negative test",
    )
    ctx.on_cleanup(
        lambda: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name)
    )
    return name


def _create_aurora_cluster(ctx, subnet_group, sg_id, param_group):
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-aur-norole-cluster-")
    instance_id = ctx.unique_name("sim2real-aur-norole-inst-")
    master_user = "admin"
    master_password = _gen_password()

    engine_info = rds.describe_db_engine_versions(
        Engine="aurora-mysql", DefaultOnly=True
    )["DBEngineVersions"][0]
    engine_version = engine_info["EngineVersion"]

    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        EngineVersion=engine_version,
        MasterUsername=master_user,
        MasterUserPassword=master_password,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        DBClusterParameterGroupName=param_group,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(rds, cluster_id))

    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        DBInstanceClass="db.t3.medium",
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, instance_id))

    _wait_for(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)[
            "DBInstances"
        ][0],
        lambda inst: inst["DBInstanceStatus"] == "available",
        timeout_s=1800,
        interval_s=30,
        desc=f"aurora instance {instance_id} available",
    )
    cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    return (
        cluster_id,
        cluster["Endpoint"],
        cluster["Port"],
        master_user,
        master_password,
    )


def _connect(endpoint, port, user, password):
    import pymysql

    deadline = time.monotonic() + 300
    last_err = None
    while time.monotonic() < deadline:
        try:
            return pymysql.connect(
                host=endpoint,
                port=port,
                user=user,
                password=password,
                connect_timeout=10,
            )
        except Exception as err:  # noqa: BLE001
            last_err = err
            time.sleep(2)
    raise AssertionError(
        f"could not open a MySQL connection to {endpoint}:{port}: {last_err}"
    )


def _own_ingress_sg(ctx, ec2, vpc_id, port):
    """A security group of this check's own in the shared VPC, admitting only the in-VPC runner on
    ``port``; the baseline's ``default`` group is never changed."""
    name = ctx.unique_name("sim2real-rds-s3-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds s3 check",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_when_free(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _delete_sg_when_free(ec2, sg_id, timeout_s=1800.0):
    """Delete the group, retrying while a deleted DB's network interfaces still hold it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(20)


def _delete_instance_and_wait(rds, instance_id):
    """Delete the instance and wait until it is gone, so the cluster and groups can follow."""
    rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=instance_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900}
    )


def _delete_cluster_and_wait(rds, cluster_id):
    """Delete the cluster and wait until it is gone, so its parameter and subnet groups can follow."""
    rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    rds.get_waiter("db_cluster_deleted").wait(
        DBClusterIdentifier=cluster_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900}
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
