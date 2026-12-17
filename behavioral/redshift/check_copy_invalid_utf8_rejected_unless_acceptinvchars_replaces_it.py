"""copy-invalid-utf8-rejected-unless-acceptinvchars-replaces-it."""
from __future__ import annotations

import json
import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-invalid-utf8-rejected-unless-acceptinvchars-replaces-it"
GROUP = "copy-encoding"
SERVICES = ["redshift"]

_DB = "dev"
_USER = "loadadmin"
_TERMINAL = ("FINISHED", "FAILED", "ABORTED")
_THROTTLED = ("Throttling", "ThrottlingException", "RequestLimitExceeded",
              "TooManyRequestsException")
# 0xFF never occurs in UTF-8; its legal neighbour is the two-byte encoding of U+00E9.
_VALID = "ab\u00e9cd".encode()
_INVALID = b"ab\xffcd"
_OBJECTS = {"valid": _VALID, "invalid": _INVALID}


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
    name = ctx.unique_name("sim2real-behav-rsenc-")
    spec = [{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": name}, tag]}]
    vpc_id = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_retry(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "DependencyViolation"), "InvalidVpcID.NotFound"))
    spec[0]["ResourceType"] = "subnet"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.73.1.0/24",
                                  AvailabilityZone=usable[0],
                                  TagSpecifications=spec)["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_with_retry(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "DependencyViolation"),
        "InvalidSubnetID.NotFound"))
    rs.create_cluster_subnet_group(ClusterSubnetGroupName=name, Description="sim2real encoding",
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
    """COPY refuses a field holding a byte that is not valid UTF-8 and leaves the table empty, loads
    its valid two-byte neighbour unchanged, and with ACCEPTINVCHARS loads the invalid field with
    the byte replaced by the given character and the replacement recorded in stl_replacements.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/copy-parameters-data-conversion.html
    """
    rs, rsd = ctx.client("redshift"), ctx.client("redshift-data")
    s3, iam, ec2 = ctx.client("s3"), ctx.client("iam"), ctx.client("ec2")
    tag = {"Key": "sim2real", "Value": CHECK}

    bucket = ctx.unique_name("sim2real-behav-rsenc-").lower()
    # S3 refuses a LocationConstraint that names us-east-1, its default Region
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [tag]})
    for label, value in _OBJECTS.items():
        s3.put_object(Bucket=bucket, Key=f"{label}/value.txt", Body=value + b"\n")

    role = ctx.unique_name("sim2real-behav-rsenc-")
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
    cluster_id = ctx.unique_name("sim2real-behav-rsenc-").lower()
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
        made = _sql(ctx, rsd, cluster_id, f"CREATE TABLE {table} (val VARCHAR(32))")
        assert made["Status"] == "FINISHED", f"CREATE TABLE {table} ended {made!r}"
        return _sql(ctx, rsd, cluster_id,
                    f"COPY {table} FROM 's3://{bucket}/{label}/' IAM_ROLE '{role_arn}' {options}")

    def held(table):
        return _rows(ctx, rsd, cluster_id,
                     f"SELECT val, LEN(val), OCTET_LENGTH(val) FROM {table} ORDER BY val")

    good = load("enc_valid", "valid")
    assert (good["Status"], good.get("Error")) == ("FINISHED", None), (
        f"COPY of valid UTF-8 must load; it ended {good['Status']!r} with {good.get('Error')!r}")
    good_rows = held("enc_valid")
    assert good_rows == [[_VALID.decode(), 5, 6]], (
        f"the valid field must read back as 5 characters in 6 bytes; got {good_rows!r}")

    bad = load("enc_invalid", "invalid")
    expected = ("ERROR: Load into table 'enc_invalid' failed.  "
                "Check 'stl_load_errors' system table for details.")
    assert (bad["Status"], bad.get("Error")) == ("FAILED", expected), (
        f"COPY of a field holding byte 0xFF must fail with {expected!r}; it ended "
        f"{bad['Status']!r} with {bad.get('Error')!r}")
    bad_rows = held("enc_invalid")
    assert bad_rows == [], f"the refused COPY must leave its table empty; it holds {bad_rows!r}"
    logged = _poll(
        lambda: _rows(ctx, rsd, cluster_id,
                      "SELECT err_code, TRIM(err_reason), line_number, TRIM(colname) "
                      "FROM stl_load_errors "
                      f"WHERE TRIM(filename) LIKE '%/{bucket}/invalid/value.txt'"),
        bool, _budget(ctx, 120), "the refused field in stl_load_errors")
    reason = ("String contains invalid or unsupported UTF8 codepoints. "
              f"Bad UTF8 hex sequence: {_INVALID[2]:02x} (error 1)")
    want_log = [[1220, reason, 1, "val"]]
    assert logged == want_log, f"stl_load_errors must hold {want_log!r}; got {logged!r}"

    fixed = load("enc_replaced", "invalid", "ACCEPTINVCHARS AS '^'")
    assert (fixed["Status"], fixed.get("Error")) == ("FINISHED", None), (
        f"the same object with ACCEPTINVCHARS must load; it ended {fixed['Status']!r} "
        f"with {fixed.get('Error')!r}")
    fixed_rows = held("enc_replaced")
    assert fixed_rows == [["ab^cd", 5, 5]], (
        f"ACCEPTINVCHARS must replace the invalid byte with '^'; got {fixed_rows!r}")
    replaced = _poll(
        lambda: _rows(ctx, rsd, cluster_id,
                      "SELECT DISTINCT line_number, TRIM(colname) FROM stl_replacements "
                      f"WHERE TRIM(filename) LIKE '%/{bucket}/invalid/value.txt'"),
        bool, _budget(ctx, 120), "the replacement in stl_replacements")
    assert replaced == [[1, "val"]], (
        f"stl_replacements must name only line 1 of column val; got {replaced!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
