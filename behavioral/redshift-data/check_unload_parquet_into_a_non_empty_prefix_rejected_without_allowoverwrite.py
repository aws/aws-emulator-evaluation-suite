"""unload-parquet-into-a-non-empty-prefix-rejected-without-allowoverwrite."""
from __future__ import annotations

import io
import json
import re
import time

import pyarrow.parquet as pq
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "unload-parquet-into-a-non-empty-prefix-rejected-without-allowoverwrite"
GROUP = "data-plane"
SERVICES = ["redshift-data"]

_PROVISION_BUDGET_S = 1200.0
_STATEMENT_BUDGET_S = 180.0
_DELETE_BUDGET_S = 420.0
_TERMINAL = ("FINISHED", "FAILED", "ABORTED")
_UUID = re.compile(r"^[a-z0-9]{8}(-[a-z0-9]{4}){3}-[a-z0-9]{12}$")
_PART = re.compile(r"^\d+_part_\d{2}\.parquet$")
_NOT_EMPTY = (
    "ERROR: Specified unload destination on S3 is not empty. Consider using a different bucket / "
    "prefix, manually removing the target files in S3, or using the ALLOWOVERWRITE option."
)
_NO_RESULT = "Query does not have result. Please check query status with DescribeStatement."


def _ignore_missing(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


def _budget(ctx, cap_s, floor_s=30.0):
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30.0))


def _poll(read, done, budget_s, what):
    deadline = time.monotonic() + budget_s
    pause = 0.5
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s:.0f}s; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _namespace_status(rss, name):
    try:
        return rss.get_namespace(namespaceName=name)["namespace"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _workgroup_status(rss, name):
    try:
        return rss.get_workgroup(workgroupName=name)["workgroup"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drain_bucket(s3, bucket):
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": o["Key"], "VersionId": o["VersionId"]}
                for o in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _listing(s3, bucket, prefix):
    """{key: ETag} of every object under ``prefix``."""
    seen = {}
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            seen[obj["Key"]] = obj["ETag"]
    return seen


def _parquet_rows(s3, bucket, prefix, keys):
    """Every row across the listed Parquet parts, after checking each part's framing and schema."""
    rows = []
    for key in sorted(keys):
        name = key[len(prefix):]
        assert key.startswith(prefix) and _PART.match(name), f"unexpected object name {key!r}"
        body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
        assert body[:4] == b"PAR1" and body[-4:] == b"PAR1", (
            f"{name} is not Parquet-framed: head {body[:4]!r}, tail {body[-4:]!r}"
        )
        part = pq.ParquetFile(io.BytesIO(body))
        assert part.schema_arrow.names == ["id", "v"], (
            f"{name} has columns {part.schema_arrow.names!r}, expected ['id', 'v']"
        )
        rows.extend(part.read().to_pylist())
    return rows


def _execute(ctx, rd, workgroup, sql):
    started = rd.execute_statement(WorkgroupName=workgroup, Database="dev", Sql=sql)
    sid = started["Id"]
    assert _UUID.match(sid), f"ExecuteStatement returned an Id not shaped as a UUID: {sid!r}"
    final = _poll(
        lambda: rd.describe_statement(Id=sid),
        lambda d: d["Status"] in _TERMINAL,
        _budget(ctx, _STATEMENT_BUDGET_S),
        "statement",
    )
    return sid, final


def _assert_unloaded(final, what):
    got = {k: final.get(k) for k in ("Status", "Error", "HasResultSet", "ResultRows", "ResultSize")}
    want = {"Status": "FINISHED", "Error": None, "HasResultSet": False, "ResultRows": 0, "ResultSize": 0}
    assert got == want, f"{what}: DescribeStatement read {got!r}, expected {want!r}"


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UNLOAD through the namespace's default role writes Parquet parts holding the selected row;
    the same UNLOAD into that non-empty prefix fails and leaves the parts untouched, while an
    UNLOAD with ALLOWOVERWRITE writes its row there, and emptying the prefix lets it finish again.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/r_UNLOAD.html
    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/serverless-security-other-services.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    rss = ctx.client("redshift-serverless")
    rd = ctx.client("redshift-data")

    bucket = ctx.unique_name("sim2real-unload-").lower()
    # CreateBucket refuses a LocationConstraint that names us-east-1, the default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drain_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-unload-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": ["redshift.amazonaws.com", "redshift-serverless.amazonaws.com"]},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of an unexpected shape: {role_arn!r}"
    )
    partition = role_arn.split(":")[1]
    writer = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
                "Resource": f"arn:{partition}:s3:::{bucket}/*",
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                "Resource": f"arn:{partition}:s3:::{bucket}",
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="write-own-bucket", PolicyDocument=json.dumps(writer))
    ctx.on_cleanup(
        _ignore_missing(
            lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="write-own-bucket"),
            "NoSuchEntity",
        )
    )

    namespace = ctx.unique_name("sim2real-unload-ns-")
    rss.create_namespace(
        namespaceName=namespace,
        dbName="dev",
        iamRoles=[role_arn],
        defaultIamRoleArn=role_arn,
        tags=[{"key": "sim2real", "value": CHECK}],
    )

    def _request_namespace_delete(name):
        """True once DeleteNamespace is accepted or the namespace is gone; False while it is busy."""
        try:
            rss.delete_namespace(namespaceName=name)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ConflictException":
                return False
            if code != "ResourceNotFoundException":
                raise
        return True

    def _delete_namespace(name=namespace):
        # The namespace refuses deletion while the removal of its workgroup is still settling.
        _poll(
            lambda: _request_namespace_delete(name),
            lambda accepted: accepted,
            _budget(ctx, _DELETE_BUDGET_S),
            "namespace delete request",
        )
        # The role and bucket are removed only once the namespace using them is gone.
        _poll(
            lambda: _namespace_status(rss, name),
            lambda s: s is None,
            _budget(ctx, _DELETE_BUDGET_S),
            "namespace delete",
        )

    ctx.on_cleanup(_delete_namespace)
    _poll(
        lambda: _namespace_status(rss, namespace),
        lambda s: s == "AVAILABLE",
        _budget(ctx, _PROVISION_BUDGET_S),
        "namespace create",
    )
    default_role = rss.get_namespace(namespaceName=namespace)["namespace"].get("defaultIamRoleArn")
    assert default_role == role_arn, (
        f"GetNamespace names {'no' if default_role is None else 'another'} role as the default role"
    )

    workgroup = ctx.unique_name("sim2real-unload-wg-")
    rss.create_workgroup(
        workgroupName=workgroup,
        namespaceName=namespace,
        baseCapacity=8,
        publiclyAccessible=False,
        subnetIds=ctx.network().subnet_ids,
        tags=[{"key": "sim2real", "value": CHECK}],
    )

    def _delete_workgroup(name=workgroup):
        _poll(
            lambda: _workgroup_status(rss, name),
            lambda s: s != "CREATING",
            _budget(ctx, _DELETE_BUDGET_S),
            "workgroup create before delete",
        )
        try:
            rss.delete_workgroup(workgroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _poll(
            lambda: _workgroup_status(rss, name),
            lambda s: s is None,
            _budget(ctx, _DELETE_BUDGET_S),
            "workgroup delete",
        )

    ctx.on_cleanup(_delete_workgroup)
    _poll(
        lambda: _workgroup_status(rss, workgroup),
        lambda s: s == "AVAILABLE",
        _budget(ctx, _PROVISION_BUDGET_S),
        "workgroup create",
    )

    prefix = "exports/daily/"
    target = f"s3://{bucket}/{prefix}"
    unload = f"UNLOAD ('SELECT 1 AS id, ''x'' AS v') TO '{target}' IAM_ROLE default FORMAT AS PARQUET"

    # Positive control: the first UNLOAD writes Parquet parts that hold exactly the selected row.
    first_id, first = _execute(ctx, rd, workgroup, unload)
    _assert_unloaded(first, "first UNLOAD")
    written = _listing(s3, bucket, prefix)
    assert written, f"no object appeared under {prefix!r} after a FINISHED UNLOAD"
    rows = _parquet_rows(s3, bucket, prefix, written)
    assert rows == [{"id": 1, "v": "x"}], f"the unloaded parts hold {rows!r}, expected one row (1, 'x')"
    assert _refusal(lambda: rd.get_statement_result(Id=first_id)) == (
        "ResourceNotFoundException",
        _NO_RESULT,
    ), "GetStatementResult on an UNLOAD did not refuse with the no-result message"

    # The identical UNLOAD into the now non-empty prefix fails and writes nothing.
    _, repeat = _execute(ctx, rd, workgroup, unload)
    error = repeat.get("Error") or ""
    got = (repeat["Status"], error.split("\n")[0], repeat.get("HasResultSet"), repeat.get("ResultRows"))
    assert got == ("FAILED", _NOT_EMPTY, False, -1), f"the repeated UNLOAD read {got!r}"
    assert re.search(rf"^\s*context:\s+Path prefix: {re.escape(target)}\*$", error, re.M), (
        f"the failure does not name the destination prefix: {error!r}"
    )
    unchanged = _listing(s3, bucket, prefix)
    assert unchanged == written, f"the refused UNLOAD changed the prefix from {written!r} to {unchanged!r}"

    # The legal neighbour: with ALLOWOVERWRITE a different row lands in the same non-empty prefix.
    overwrite_sql = (
        f"UNLOAD ('SELECT 2 AS id, ''y'' AS v') TO '{target}' IAM_ROLE default FORMAT AS PARQUET ALLOWOVERWRITE"
    )
    _, overwrite = _execute(ctx, rd, workgroup, overwrite_sql)
    _assert_unloaded(overwrite, "UNLOAD with ALLOWOVERWRITE")
    after = _listing(s3, bucket, prefix)
    rows = _parquet_rows(s3, bucket, prefix, after)
    fresh = [r for r in rows if r == {"id": 2, "v": "y"}]
    assert len(fresh) == 1, f"the prefix holds {rows!r}, expected the overwritten row (2, 'y') once"
    assert all(r in ({"id": 1, "v": "x"}, {"id": 2, "v": "y"}) for r in rows), (
        f"the prefix holds rows no UNLOAD wrote: {rows!r}"
    )

    # Restored: once the prefix is emptied, the identical UNLOAD finishes again.
    s3.delete_objects(
        Bucket=bucket, Delete={"Objects": [{"Key": k} for k in sorted(after)], "Quiet": True}
    )
    emptied = _listing(s3, bucket, prefix)
    assert emptied == {}, f"the prefix still lists {sorted(emptied)!r} after the delete"
    _, again = _execute(ctx, rd, workgroup, unload)
    _assert_unloaded(again, "UNLOAD into the emptied prefix")
    rows = _parquet_rows(s3, bucket, prefix, _listing(s3, bucket, prefix))
    assert rows == [{"id": 1, "v": "x"}], f"the re-unloaded parts hold {rows!r}, expected one row (1, 'x')"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
