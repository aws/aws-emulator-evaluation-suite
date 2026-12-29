"""output-bucket-without-get-bucket-location-permission-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "output-bucket-without-get-bucket-location-permission-rejected"
GROUP = "query-results"
SERVICES = ["athena", "s3"]

_BUCKET_ACTIONS = ("s3:GetBucketLocation", "s3:ListBucket")
_OBJECT_ACTIONS = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload",
                   "s3:ListMultipartUploadParts"]
_QUERY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SQL = "SELECT 'reached' AS outcome"
_SESSION = "sim2real-query"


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


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object of ``bucket``, then the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _role(ctx, iam, part: str, label: str, bucket: str, workgroup_arn: str,
          bucket_actions: list) -> tuple:
    """A role this account may assume, allowed to run queries in the workgroup and to use
    the bucket's objects plus ``bucket_actions`` on the bucket itself; returns (name, ARN)."""
    name = ctx.unique_name(f"sim2real-xsvc-ath-{label}-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:{part}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:{re.escape(part)}:iam::{ctx.account}:role/{re.escape(name)}",
                        arn), f"CreateRole returned an ARN of the wrong form: {arn!r}"
    statements = [
        {"Effect": "Allow", "Action": ["athena:StartQueryExecution", "athena:GetQueryExecution",
                                       "athena:GetQueryResults"], "Resource": workgroup_arn},
        {"Effect": "Allow", "Action": _OBJECT_ACTIONS, "Resource": f"arn:{part}:s3:::{bucket}/*"},
    ]
    if bucket_actions:
        statements.append({"Effect": "Allow", "Action": bucket_actions,
                           "Resource": f"arn:{part}:s3:::{bucket}"})
    iam.put_role_policy(RoleName=name, PolicyName="query-access",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role_policy(
        RoleName=n, PolicyName="query-access"), "NoSuchEntity"))
    return name, arn


def _session(ctx, sts, part: str, name: str, role_arn: str):
    """An Athena client signed as ``role_arn``, once the new role can be assumed."""
    for attempt in range(10):
        try:
            assumed = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            # A new role is refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    caller = assumed["AssumedRoleUser"]["Arn"]
    assert caller == f"arn:{part}:sts::{ctx.account}:assumed-role/{name}/{_SESSION}", (
        f"AssumeRole returned an assumed-role ARN of the wrong form: {caller!r}"
    )
    creds = assumed["Credentials"]
    return ctx.client("athena", creds={"aws_access_key_id": creds["AccessKeyId"],
                                       "aws_secret_access_key": creds["SecretAccessKey"],
                                       "aws_session_token": creds["SessionToken"]})


def _start(athena, workgroup: str, retry_codes: tuple) -> dict:
    """StartQueryExecution's answer: ``{"id": ...}`` or ``{"error": (code, message)}``.

    ``retry_codes`` are the codes a role's not yet propagated policy answers with.
    """
    for attempt in range(10):
        try:
            return {"id": athena.start_query_execution(QueryString=_SQL,
                                                       WorkGroup=workgroup)["QueryExecutionId"]}
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] not in retry_codes or attempt == 9:
                return {"error": (err["Code"], err.get("Message", ""))}
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _finish(ctx, athena, qid: str) -> dict:
    left = ctx.time_left()
    cap = 180.0 if left is None else max(5.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {execution['Status']['State']!r} for {cap:.0f}s")
        time.sleep(1)


def _executions(athena, workgroup: str) -> set:
    ids, token = set(), None
    while True:
        page = athena.list_query_executions(WorkGroup=workgroup,
                                            **({"NextToken": token} if token else {}))
        ids.update(page.get("QueryExecutionIds", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A role lacking s3:GetBucketLocation on the output bucket is refused InvalidRequestException
    and starts no query; its twin that also holds GetBucketLocation runs and writes the results.

    Reference: https://docs.aws.amazon.com/athena/latest/ug/s3-permissions.html
    """
    athena = ctx.client("athena")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-athout-").lower()
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that takes none.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    workgroup = ctx.unique_name("sim2real-xsvc-athwg-")
    athena.create_work_group(
        Name=workgroup,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/results/"},
                       "EnforceWorkGroupConfiguration": True,
                       "PublishCloudWatchMetricsEnabled": False},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=workgroup,
                                                    RecursiveDeleteOption=True))
    part = sts.get_caller_identity()["Arn"].split(":")[1]
    workgroup_arn = f"arn:{part}:athena:{ctx.region}:{ctx.account}:workgroup/{workgroup}"

    roles = {
        "full": _role(ctx, iam, part, "full", bucket, workgroup_arn, list(_BUCKET_ACTIONS)),
        "nolocation": _role(ctx, iam, part, "noloc", bucket, workgroup_arn, ["s3:ListBucket"]),
    }
    clients = {label: _session(ctx, sts, part, name, arn)
               for label, (name, arn) in roles.items()}

    # The control's policy may reach Athena in parts, so it waits through both refusals.
    control = _start(clients["full"], workgroup,
                     ("AccessDeniedException", "InvalidRequestException"))
    assert "id" in control, f"the role allowed both bucket actions was refused: {control!r}"
    qid = control["id"]
    assert _QUERY_ID.fullmatch(qid), f"QueryExecutionId {qid!r} is not a lowercase UUID"
    execution = _finish(ctx, clients["full"], qid)
    assert execution["Status"]["State"] == "SUCCEEDED", (
        f"the control query ended {execution['Status']!r}"
    )
    rows = clients["full"].get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    values = [[c.get("VarCharValue") for c in r["Data"]] for r in rows]
    assert values == [["outcome"], ["reached"]], f"the control query returned {values!r}"
    body = s3.get_object(Bucket=bucket, Key=f"results/{qid}.csv")["Body"].read().decode()
    assert body.splitlines() == ['"outcome"', '"reached"'], f"the result object holds {body!r}"

    expected = ("InvalidRequestException", f"Unable to verify/create output bucket {bucket}")
    # Only Athena's own permission can still be propagating for this role.
    got = _start(clients["nolocation"], workgroup, ("AccessDeniedException",))
    assert got == {"error": expected}, (
        f"the role without s3:GetBucketLocation got {got!r}, expected {expected!r}"
    )

    listed: set = set()
    deadline = time.monotonic() + 60
    while qid not in listed:
        listed = _executions(athena, workgroup)
        if time.monotonic() > deadline:
            raise AssertionError(f"the control query never listed in its workgroup: {listed!r}")
        time.sleep(1)
    assert listed == {qid}, f"the workgroup lists executions {sorted(listed)!r}, expected only {qid!r}"
    keys = sorted(o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix="results/") for o in page.get("Contents", []))
    assert keys and all(k.startswith(f"results/{qid}") for k in keys), (
        f"the output prefix holds {keys!r}; only the control query's objects belong there"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
