"""query-results-written-by-a-role-without-list-bucket."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-results-written-by-a-role-without-list-bucket"
GROUP = "query-results"
SERVICES = ["athena", "s3"]

_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SESSION = "sim2real-nolist"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_then_delete(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _assume(sts, role_arn: str) -> dict:
    """Credentials of ``role_arn``; a just-created role is refused until IAM propagates it."""
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A role holding s3:GetBucketLocation and object access but not s3:ListBucket on the output
    bucket runs a query to SUCCEEDED and reads its rows, while S3 refuses that role a listing
    until s3:ListBucket is granted.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/s3-permissions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    part = sts.get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-nolist-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that takes none.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-nolistwg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/out/"},
                       "EnforceWorkGroupConfiguration": True,
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup,
                                                    RecursiveDeleteOption=True))

    role = ctx.unique_name("sim2real-xsvc-nolist-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{part}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(part)}:iam::{ctx.account}:role/{re.escape(role)}",
                        role_arn), f"CreateRole returned an ARN of the wrong form: {role_arn!r}"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["athena:StartQueryExecution", "athena:GetQueryExecution",
                    "athena:GetQueryResults"],
         "Resource": f"arn:{part}:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"},
        {"Effect": "Allow", "Action": "s3:GetBucketLocation",
         "Resource": f"arn:{part}:s3:::{bucket}"},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject",
                                       "s3:AbortMultipartUpload"],
         "Resource": f"arn:{part}:s3:::{bucket}/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="results-no-list",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="results-no-list"), "NoSuchEntity"))

    assumed = _assume(sts, role_arn)
    caller = assumed["AssumedRoleUser"]["Arn"]
    assert caller == f"arn:{part}:sts::{ctx.account}:assumed-role/{role}/{_SESSION}", (
        f"the assumed-role ARN has the wrong form: {caller!r}"
    )
    creds = {"aws_access_key_id": assumed["Credentials"]["AccessKeyId"],
             "aws_secret_access_key": assumed["Credentials"]["SecretAccessKey"],
             "aws_session_token": assumed["Credentials"]["SessionToken"]}
    role_athena = ctx.client("athena", creds=creds)
    role_s3 = ctx.client("s3", creds=creds)

    qid = None
    for attempt in range(10):
        try:
            qid = role_athena.start_query_execution(
                QueryString="SELECT 7 * 6 AS answer", WorkGroup=workgroup)["QueryExecutionId"]
            break
        except ClientError as exc:
            # The inline policy is refused in parts until IAM propagates it.
            if exc.response["Error"]["Code"] not in ("AccessDeniedException",
                                                     "InvalidRequestException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    assert isinstance(qid, str) and _QUERY_ID.fullmatch(qid), f"QueryExecutionId {qid!r}"

    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        status = role_athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the query stayed {status['State']!r} for {cap:.0f}s")
        time.sleep(1)
    assert status["State"] == "SUCCEEDED", f"the query without s3:ListBucket ended {status!r}"

    rows = role_athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    got = [[c.get("VarCharValue") for c in r["Data"]] for r in rows]
    assert got == [["answer"], ["42"]], f"the role read back {got!r}, expected the header and 42"
    result_key = f"out/{qid}.csv"
    body = role_s3.get_object(Bucket=bucket, Key=result_key)["Body"].read().decode()
    assert body.splitlines() == ['"answer"', '"42"'], f"the result object holds {body!r}"

    denied = _refusal(lambda: role_s3.list_objects_v2(Bucket=bucket, Prefix="out/"))
    want = ("AccessDenied",
            f"User: {caller} is not authorized to perform: s3:ListBucket on resource: "
            f"\"arn:{part}:s3:::{bucket}\" because no identity-based policy allows the "
            f"s3:ListBucket action")
    assert denied == want, f"listing the output bucket as the role gave {denied!r}, want {want!r}"

    # Granting s3:ListBucket on the bucket lets the identical listing through.
    policy["Statement"][1]["Action"] = ["s3:GetBucketLocation", "s3:ListBucket"]
    iam.put_role_policy(RoleName=role, PolicyName="results-no-list",
                        PolicyDocument=json.dumps(policy))
    listing = None
    for attempt in range(10):
        try:
            listing = role_s3.list_objects_v2(Bucket=bucket, Prefix="out/")
            break
        except ClientError as exc:
            # The widened policy is refused until IAM propagates it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    keys = sorted(o["Key"] for o in listing.get("Contents", []))
    assert result_key in keys and all(k.startswith(f"out/{qid}") for k in keys), (
        f"the role's listing of the output prefix holds {keys!r}, expected the query's results"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
