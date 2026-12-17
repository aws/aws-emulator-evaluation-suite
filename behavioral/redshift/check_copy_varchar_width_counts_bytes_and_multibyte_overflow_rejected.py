"""copy-varchar-width-counts-bytes-and-multibyte-overflow-rejected."""
from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-varchar-width-counts-bytes-and-multibyte-overflow-rejected"
GROUP = "copy-column-width"
SERVICES = ["redshift"]

_WIDTH = 8
_DB = "dev"
_USER = "loadadmin"
_TERMINAL = ("FINISHED", "FAILED", "ABORTED")
_THROTTLED = ("Throttling", "ThrottlingException", "RequestLimitExceeded",
              "TooManyRequestsException")
# U+00E9 is two bytes in UTF-8: four of them fill the width, and one more ASCII byte overflows it
# while the value is still only five characters long.
_FILLS = "\u00e9" * 4
_OVERFLOWS = _FILLS + "a"
_OBJECTS = {"fills": _FILLS, "overflows": _OVERFLOWS}


def _admin_password():
    """A fresh admin password per run; SQL runs through the Data API as the DB user."""
    chars = [secrets.choice(string.ascii_uppercase), secrets.choice(string.ascii_lowercase),
             secrets.choice(string.digits)]
    chars += [secrets.choice(string.ascii_letters + string.digits) for _ in range(21)]
    return "".join(chars)


def _call(fn, attempts=8):
    """Run ``fn``, backing off only on throttling."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _THROTTLED or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _poll(read, ready, budget_s, what):
    """Read until ``ready`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _budget(ctx, want):
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _status(rs, cluster_id):
    try:
        found = rs.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ClusterNotFound":
            return "gone"
        raise
    return found[0]["ClusterStatus"]


def _drop_cluster(rs, cluster_id):
    """Delete without a final snapshot and wait until the cluster no longer describes."""
    for _ in range(30):
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ClusterNotFound":
                return
            if code != "InvalidClusterState":
                raise
            # still creating or modifying: wait for it to settle, then delete once more
            _poll(lambda: _status(rs, cluster_id), lambda s: s in ("available", "gone"),
                  900, "a deletable cluster state")
    _poll(lambda: _status(rs, cluster_id), lambda s: s == "gone", 1200, "cluster deletion")


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role):
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_with_retry(fn, busy_code, attempts=10):
    """Delete once the dependency the cluster held is released; bounded with backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != busy_code or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))
    return None


def _network(ctx, ec2, rs, node_type, tag):
    """A private VPC with one subnet in a zone that offers the node type, as a subnet group."""
    zones = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate(
            NodeType=node_type):
        for opt in page["OrderableClusterOptions"]:
            zones.update(z["Name"] for z in opt.get("AvailabilityZones", []))
    usable = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in zones)
    assert usable, f"no available zone offers {node_type!r}; it is offered in {sorted(zones)!r}"
    name = ctx.unique_name("sim2real-behav-rswid-")
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}, tag]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_retry(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "DependencyViolation"), "InvalidVpcID.NotFound"))
    spec[0]["ResourceType"] = "subnet"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.72.1.0/24",
                                  AvailabilityZone=usable[0],
                                  TagSpecifications=spec)["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_retry(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "DependencyViolation"),
        "InvalidSubnetID.NotFound"))
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=name, Description="sim2real column width",
                                   SubnetIds=[subnet_id], Tags=[tag])
    ctx.on_cleanup(_teardown(lambda: _delete_with_retry(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name),
        "InvalidClusterSubnetGroupStateFault"), "ClusterSubnetGroupNotFoundFault"))
    return name


def _node_type(rs):
    offered = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate():
        offered.update(o["NodeType"] for o in page["OrderableClusterOptions"]
                       if o["ClusterType"] == "single-node")
    for want in ("ra3.large", "ra3.xlplus"):
        if want in offered:
            return want
    raise AssertionError(f"no small single-node type is orderable; offered {sorted(offered)!r}")


def _sql(ctx, rsd, cluster_id, sql):
    """Run one statement through the Data API and return its terminal description."""
    sid = _call(lambda: rsd.execute_statement(
        ClusterIdentifier=cluster_id, Database=_DB, DbUser=_USER, Sql=sql))["Id"]
    return _poll(lambda: _call(lambda: rsd.describe_statement(Id=sid)),
                 lambda d: d["Status"] in _TERMINAL, _budget(ctx, 600), f"statement {sql[:40]!r}")


def _rows(ctx, rsd, cluster_id, sql):
    done = _sql(ctx, rsd, cluster_id, sql)
    assert done["Status"] == "FINISHED", f"{sql!r} ended {done['Status']!r}: {done.get('Error')!r}"
    out = rsd.get_statement_result(Id=done["Id"])["Records"]
    return [[next(iter(cell.values())) for cell in rec] for rec in out]


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """COPY measures a VARCHAR width in bytes: a 5-character value of 9 UTF-8 bytes is refused for
    VARCHAR(8) and leaves the table empty, while 4 two-byte characters load whole and
    TRUNCATECOLUMNS cuts the refused value back to them on a character boundary.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/r_Character_types.html
    Reference: https://docs.aws.amazon.com/redshift/latest/dg/copy-parameters-data-conversion.html
    """
    rs, rsd = ctx.client("redshift"), ctx.client("redshift-data")
    s3, iam, ec2 = ctx.client("s3"), ctx.client("iam"), ctx.client("ec2")
    tag = {"Key": "sim2real", "Value": CHECK}

    bucket = ctx.unique_name("sim2real-behav-rswid-").lower()
    # S3 refuses a LocationConstraint that names us-east-1, its default Region
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [tag]})
    for label, value in _OBJECTS.items():
        s3.put_object(Bucket=bucket, Key=f"{label}/value.txt", Body=(value + "\n").encode())

    role = ctx.unique_name("sim2real-behav-rswid-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "redshift.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[tag])["Role"]["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected shape for the role it made: {role_arn!r}")
    partition = role_arn.split(":")[1]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-load-bucket", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:{partition}:s3:::{bucket}"},
        ]}))

    node_type = _node_type(rs)
    group = _network(ctx, ec2, rs, node_type, tag)
    cluster_id = ctx.unique_name("sim2real-behav-rswid-").lower()
    ctx.on_cleanup(lambda: _drop_cluster(rs, cluster_id))
    password = _admin_password()
    for attempt in range(10):
        try:
            rs.create_cluster(
                ClusterIdentifier=cluster_id, ClusterType="single-node", NodeType=node_type,
                MasterUsername=_USER, MasterUserPassword=password, DBName=_DB,
                ClusterSubnetGroupName=group, PubliclyAccessible=False,
                AutomatedSnapshotRetentionPeriod=1, IamRoles=[role_arn], Tags=[tag])
            break
        except ClientError as exc:
            # a role created moments ago may not be visible to the cluster create yet
            if exc.response["Error"]["Code"] != "InvalidIamRoleFault" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    state = _poll(lambda: _status(rs, cluster_id),
                  lambda s: s not in ("creating", "modifying"), _budget(ctx, 1500),
                  "cluster creation")
    assert state == "available", f"cluster ended creation as {state!r}, expected 'available'"

    def load(table, label, options=""):
        made = _sql(ctx, rsd, cluster_id, f"CREATE TABLE {table} (val VARCHAR({_WIDTH}))")
        assert made["Status"] == "FINISHED", f"CREATE TABLE {table} ended {made!r}"
        return _sql(ctx, rsd, cluster_id,
                    f"COPY {table} FROM 's3://{bucket}/{label}/' IAM_ROLE '{role_arn}' {options}")

    def held(table):
        return _rows(ctx, rsd, cluster_id,
                     f"SELECT val, LEN(val), OCTET_LENGTH(val) FROM {table} ORDER BY val")

    fit = load("width_fills", "fills")
    assert (fit["Status"], fit.get("Error")) == ("FINISHED", None), (
        f"COPY of 4 two-byte characters into VARCHAR({_WIDTH}) must load; it ended "
        f"{fit['Status']!r} with {fit.get('Error')!r}")
    fit_rows = held("width_fills")
    assert fit_rows == [[_FILLS, 4, 8]], (
        f"the loaded value must read back whole as 4 characters in 8 bytes; got {fit_rows!r}")

    over = load("width_overflows", "overflows")
    expected = ("ERROR: Load into table 'width_overflows' failed.  "
                "Check 'stl_load_errors' system table for details.")
    assert (over["Status"], over.get("Error")) == ("FAILED", expected), (
        f"COPY of a 9-byte, 5-character value into VARCHAR({_WIDTH}) must fail with "
        f"{expected!r}; it ended {over['Status']!r} with {over.get('Error')!r}")
    over_rows = held("width_overflows")
    assert over_rows == [], f"the refused COPY must leave its table empty; it holds {over_rows!r}"
    logged = _poll(
        lambda: _rows(ctx, rsd, cluster_id,
                      "SELECT err_code, TRIM(err_reason), line_number, TRIM(colname), "
                      "TRIM(raw_field_value) FROM stl_load_errors "
                      f"WHERE TRIM(filename) LIKE '%/{bucket}/overflows/value.txt'"),
        bool, _budget(ctx, 120), "the refused value in stl_load_errors")
    # the logged raw value shows each byte outside ASCII as one dot, so it spells the byte count
    shown = "." * len(_FILLS.encode()) + "a"
    want_log = [[1204, "String length exceeds DDL length", 1, "val", shown]]
    assert logged == want_log, f"stl_load_errors must hold {want_log!r}; got {logged!r}"

    cut = load("width_truncated", "overflows", "TRUNCATECOLUMNS")
    assert (cut["Status"], cut.get("Error")) == ("FINISHED", None), (
        f"the same object with TRUNCATECOLUMNS must load; it ended {cut['Status']!r} "
        f"with {cut.get('Error')!r}")
    cut_rows = held("width_truncated")
    assert cut_rows == [[_FILLS, 4, 8]], (
        f"TRUNCATECOLUMNS must keep the 4 whole two-byte characters that fit {_WIDTH} bytes; "
        f"got {cut_rows!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
