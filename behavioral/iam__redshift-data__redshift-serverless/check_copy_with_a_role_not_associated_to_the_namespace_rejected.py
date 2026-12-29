"""copy-with-a-role-not-associated-to-the-namespace-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-with-a-role-not-associated-to-the-namespace-rejected"
GROUP = "permissions"
SERVICES = ["iam", "redshift-data", "redshift-serverless"]

_ROWS = [(1, "north"), (2, "south"), (3, "east")]
_TERMINAL = ("FINISHED", "FAILED", "ABORTED")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _gone_ok(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return _run


def _wait(read, done, *, what: str, ctx, cap_s: float = 900.0, pause_s: float = 2.0):
    """Read until ``done(value)``, bounded by the check's remaining time; raises on timeout."""
    left = ctx.time_left()
    left = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    deadline = time.monotonic() + left
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {left:.0f}s, last read {seen!r}")
        time.sleep(pause_s)


def _status_or_none(get, key: str, **kw):
    try:
        return get(**kw)[key]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_serverless(ctx, delete, read, what: str):
    """Delete once the resource accepts it (it refuses while settling), then wait until absent."""

    def _run() -> None:
        for attempt in range(10):
            try:
                delete()
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or attempt == 9:
                    raise
                time.sleep(min(60, 5 * 2 ** attempt))
        _wait(read, lambda s: s is None, what=f"{what} deleted", ctx=ctx, pause_s=5.0)

    return _run


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _reader_role(ctx, iam, bucket: str, label: str, partition: str) -> str:
    """A role Redshift may assume that reads only the check's own bucket."""
    name = ctx.unique_name(f"sim2real-xsvc-rsrole-{label}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": ["redshift.amazonaws.com", "redshift-serverless.amazonaws.com"]},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    read = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": "s3:ListBucket",
             "Resource": f"arn:{partition}:s3:::{bucket}"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="read-own-bucket", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(_gone_ok(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="read-own-bucket"),
        "NoSuchEntity"))
    assert arn == f"arn:{partition}:iam::{ctx.account}:role/{name}", f"role ARN {arn!r}"
    return arn


def _run_sql(ctx, rd, workgroup: str, sql: str) -> dict:
    sid = rd.execute_statement(WorkgroupName=workgroup, Database="dev", Sql=sql)["Id"]
    assert _UUID.fullmatch(sid), f"ExecuteStatement Id is not a UUID: {sid!r}"
    return _wait(lambda: rd.describe_statement(Id=sid), lambda d: d["Status"] in _TERMINAL,
                 what=f"statement {sql[:40]!r} terminal", ctx=ctx, cap_s=300.0)


def _copy(ctx, rd, workgroup: str, table: str, source: str, role_arn: str) -> dict:
    return _run_sql(ctx, rd, workgroup,
                    f"COPY {table} FROM '{source}' IAM_ROLE '{role_arn}' CSV")


def _still_propagating(first_line: str, role_arn: str) -> bool:
    """A COPY failure that a role or its inline policy still reaching Redshift explains."""
    if "exception name : UnauthorizedException," in first_line and role_arn in first_line:
        return True
    return "S3ServiceException:Access Denied" in first_line


def _copy_until_loaded(ctx, rd, workgroup, table, source, role_arn) -> dict:
    """COPY with a newly made role, retried only while the failure names role propagation."""
    seen = []
    for attempt in range(8):
        final = _copy(ctx, rd, workgroup, table, source, role_arn)
        if final["Status"] == "FINISHED":
            return final
        first_line = final.get("Error", "").split("\n", 1)[0]
        seen.append(f"{final['Status']}: {first_line}")
        if final["Status"] != "FAILED" or not _still_propagating(first_line, role_arn):
            raise AssertionError(f"COPY with the role failed for a reason other than propagation: {seen!r}")
        time.sleep(min(30, 4 * 2 ** attempt))
    raise AssertionError(f"COPY with the role never finished; failures seen: {seen!r}")


def _rows(ctx, rd, workgroup: str, table: str) -> list:
    final = _run_sql(ctx, rd, workgroup, f"SELECT id, label FROM {table} ORDER BY id")
    assert final["Status"] == "FINISHED", f"SELECT ended {final['Status']!r}: {final.get('Error')!r}"
    records = rd.get_statement_result(Id=final["Id"])["Records"]
    return [(r[0]["longValue"], r[1]["stringValue"]) for r in records]


_ROLE_ENTRY = re.compile(r"IamRole\(applyStatus=([a-z-]+), iamRoleArn=(arn:[^,()\s]+)\)")


def _associated(rss, namespace: str) -> dict:
    """The namespace's roles as ``{role ARN: applyStatus}``, each entry parsed whole."""
    entries = rss.get_namespace(namespaceName=namespace)["namespace"]["iamRoles"]
    parsed = {}
    for entry in entries:
        match = _ROLE_ENTRY.fullmatch(entry)
        assert match, f"iamRoles entry has an unexpected form: {entry!r}"
        parsed[match.group(2)] = match.group(1)
    return parsed


def _in_sync(roles: dict, expected: set) -> bool:
    return set(roles) == expected and all(v == "in-sync" for v in roles.values())


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A namespace's COPY may assume only the IAM roles associated with it: a readable role
    outside the namespace's list is refused, and loads once UpdateNamespace associates it.

    Reference: https://docs.aws.amazon.com/redshift/latest/mgmt/serverless-security-other-services.html
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    rss = ctx.client("redshift-serverless")
    rd = ctx.client("redshift-data")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-rscopy-").lower()[:63]
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(_gone_ok(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    body = "".join(f"{i},{label}\n" for i, label in _ROWS)
    s3.put_object(Bucket=bucket, Key="rows.csv", Body=body.encode())
    source = f"s3://{bucket}/rows.csv"

    # The role kept outside the namespace is made first, so it is never the younger one.
    outside_arn = _reader_role(ctx, iam, bucket, "out", partition)
    member_arn = _reader_role(ctx, iam, bucket, "in", partition)

    namespace = ctx.unique_name("sim2real-xsvc-rsns-").lower()[:64]
    workgroup = ctx.unique_name("sim2real-xsvc-rswg-").lower()[:64]
    rss.create_namespace(namespaceName=namespace, dbName="dev", iamRoles=[member_arn],
                         defaultIamRoleArn=member_arn,
                         tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_remove_serverless(
        ctx, lambda: rss.delete_namespace(namespaceName=namespace),
        lambda: _status_or_none(rss.get_namespace, "namespace", namespaceName=namespace),
        f"namespace {namespace}"))
    rss.create_workgroup(workgroupName=workgroup, namespaceName=namespace, baseCapacity=8,
                         publiclyAccessible=False, subnetIds=ctx.network().subnet_ids,
                         tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(_remove_serverless(
        ctx, lambda: rss.delete_workgroup(workgroupName=workgroup),
        lambda: _status_or_none(rss.get_workgroup, "workgroup", workgroupName=workgroup),
        f"workgroup {workgroup}"))

    _wait(lambda: _status_or_none(rss.get_workgroup, "workgroup", workgroupName=workgroup),
          lambda s: s == "AVAILABLE", what=f"workgroup {workgroup} AVAILABLE", ctx=ctx,
          pause_s=2.0)
    _wait(lambda: _associated(rss, namespace), lambda r: _in_sync(r, {member_arn}),
          what="only the member role associated and in sync", ctx=ctx)

    table = ctx.unique_name("sim2real_loaded_").replace("-", "_").lower()
    made = _run_sql(ctx, rd, workgroup, f"CREATE TABLE {table} (id INT, label VARCHAR(16))")
    assert made["Status"] == "FINISHED", f"CREATE TABLE ended {made['Status']!r}: {made.get('Error')!r}"

    # Positive control: the associated role loads the object.
    _copy_until_loaded(ctx, rd, workgroup, table, source, member_arn)
    assert _rows(ctx, rd, workgroup, table) == _ROWS, "COPY through the associated role lost rows"
    cleared = _run_sql(ctx, rd, workgroup, f"DELETE FROM {table}")
    assert cleared["Status"] == "FINISHED", f"DELETE ended {cleared['Status']!r}"

    # The one break: a role with the same permissions that the namespace does not list.
    refused = _copy(ctx, rd, workgroup, table, source, outside_arn)
    assert refused["Status"] == "FAILED", (
        f"COPY through an unassociated role ended {refused['Status']!r}, expected FAILED")
    error = refused.get("Error", "")
    first_line = error.split("\n", 1)[0]
    assert first_line.startswith("ERROR: exception name : UnauthorizedException,") and (
        f"message: The requested role {outside_arn} is not associated to cluster," in first_line), (
        f"the refusal does not name the unassociated role: {first_line!r}")
    assert _rows(ctx, rd, workgroup, table) == [], "the refused COPY still loaded rows"

    # Restore: associate the role (iamRoles moves together with defaultIamRoleArn).
    rss.update_namespace(namespaceName=namespace, iamRoles=[member_arn, outside_arn],
                         defaultIamRoleArn=member_arn)
    _wait(lambda: _associated(rss, namespace), lambda r: _in_sync(r, {member_arn, outside_arn}),
          what="both roles associated and in sync", ctx=ctx)
    _wait(lambda: _status_or_none(rss.get_namespace, "namespace", namespaceName=namespace),
          lambda s: s == "AVAILABLE", what=f"namespace {namespace} AVAILABLE", ctx=ctx)
    _wait(lambda: _status_or_none(rss.get_workgroup, "workgroup", workgroupName=workgroup),
          lambda s: s == "AVAILABLE", what=f"workgroup {workgroup} AVAILABLE again", ctx=ctx)

    _copy_until_loaded(ctx, rd, workgroup, table, source, outside_arn)
    assert _rows(ctx, rd, workgroup, table) == _ROWS, "COPY through the newly associated role lost rows"

    # Compute and namespace go inside the check's own budget, before the roles they hold.
    _remove_serverless(
        ctx, lambda: rss.delete_workgroup(workgroupName=workgroup),
        lambda: _status_or_none(rss.get_workgroup, "workgroup", workgroupName=workgroup),
        f"workgroup {workgroup}")()
    _remove_serverless(
        ctx, lambda: rss.delete_namespace(namespaceName=namespace),
        lambda: _status_or_none(rss.get_namespace, "namespace", namespaceName=namespace),
        f"namespace {namespace}")()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
