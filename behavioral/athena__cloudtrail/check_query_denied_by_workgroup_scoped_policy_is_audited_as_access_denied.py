"""query-denied-by-workgroup-scoped-policy-is-audited-as-access-denied."""

from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "query-denied-by-workgroup-scoped-policy-is-audited-as-access-denied"
GROUP = "audit"
SERVICES = ["athena", "cloudtrail"]

_QUERY = "SELECT 6 * 7 AS product"
# Athena writes a CSV result with its column header and every value double-quoted.
_ROWS = '"product"\n"42"\n'
# Event history indexes a management event a few minutes after the call; this bounds the poll.
_TRAIL_BUDGET_S = 600.0
_QUERY_BUDGET_S = 120.0
# A new role's trust and inline policy take effect some seconds after IAM accepts them.
_GRANT_ATTEMPTS = 9
_PAGES = 30


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message, request id) of a call that must be refused; a success raises."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"the call was accepted where a refusal is due: {resp!r}")


def _empty_and_delete_bucket(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_role(iam, name):
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _result_text(s3, uri):
    """The text of the result object a query wrote at its s3:// output location."""
    bucket, _, key = uri[len("s3://") :].partition("/")
    return s3.get_object(Bucket=bucket, Key=key)["Body"].read().decode("utf-8")


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _until_granted(call):
    """call(), retried while IAM has not yet made the new role or its grant effective."""
    for attempt in range(_GRANT_ATTEMPTS):
        try:
            return call()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDenied", "AccessDeniedException"):
                raise
            if attempt == _GRANT_ATTEMPTS - 1:
                raise AssertionError(
                    f"the granted call stayed refused: {exc.response['Error']!r}"
                ) from exc
            time.sleep(min(1.5 * 2**attempt, 15.0))
    raise AssertionError("unreachable")


def _query_state(ctx, athena, qid):
    deadline = time.monotonic() + _cap(ctx, _QUERY_BUDGET_S)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] in ("SUCCEEDED", "FAILED", "CANCELLED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"query {qid} still {status['State']!r} at its deadline")
        time.sleep(1.0)


def _trail_records(ctx, ct, since, request_ids):
    """The StartQueryExecution records whose requestID is one of request_ids, keyed by it."""
    deadline = time.monotonic() + _cap(ctx, _TRAIL_BUDGET_S)
    found = {}
    while True:
        token = None
        for _ in range(_PAGES):
            kw = {
                "StartTime": since,
                "EndTime": datetime.datetime.now(datetime.timezone.utc)
                + datetime.timedelta(minutes=5),
                "LookupAttributes": [
                    {"AttributeKey": "EventName", "AttributeValue": "StartQueryExecution"}
                ],
                "MaxResults": 50,
            }
            if token:
                kw["NextToken"] = token
            page = ct.lookup_events(**kw)
            for event in page["Events"]:
                record = json.loads(event["CloudTrailEvent"])
                if record.get("requestID") in request_ids:
                    found[record["requestID"]] = record
            token = page.get("NextToken")
            if not token:
                break
        if len(found) == len(request_ids):
            return found
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history holds {len(found)} of the {len(request_ids)} StartQueryExecution "
                f"records by request id"
            )
        time.sleep(2.0)


def _workgroup(ctx, athena, bucket, label):
    name = ctx.unique_name(f"sim2real-xsvc-aqdn-{label}-")[:128]
    athena.create_work_group(
        Name=name,
        Configuration={"ResultConfiguration": {"OutputLocation": f"s3://{bucket}/{label}/"}},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))
    return name


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A role allowed StartQueryExecution on one workgroup is refused it on another, and the audit
    trail records that call as AccessDenied with no request parameters, beside the granted query."""
    athena = ctx.client("athena")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-aqdn-").lower()[:63]
    # S3 refuses a LocationConstraint naming us-east-1, the one Region that omits it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    granted_wg = _workgroup(ctx, athena, bucket, "ok")
    granted_location = f"s3://{bucket}/ok/"
    denied_wg = _workgroup(ctx, athena, bucket, "no")
    granted_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{granted_wg}"
    denied_arn = f"arn:aws:athena:{ctx.region}:{ctx.account}:workgroup/{denied_wg}"

    role_name = ctx.unique_name("sim2real-xsvc-aqdn-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role_name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "athena:StartQueryExecution",
                    "athena:GetQueryExecution",
                ],
                "Resource": granted_arn,
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetBucketLocation", "s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="one-workgroup", PolicyDocument=json.dumps(grant))

    session = _until_granted(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=ctx.unique_name("aqdn")[:64])
    )
    creds = session["Credentials"]
    session_arn = session["AssumedRoleUser"]["Arn"]
    role_athena = ctx.client(
        "athena",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )

    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)

    started = _until_granted(
        lambda: role_athena.start_query_execution(QueryString=_QUERY, WorkGroup=granted_wg)
    )
    qid = started["QueryExecutionId"]
    granted_rid = started["ResponseMetadata"]["RequestId"]
    assert isinstance(qid, str) and len(qid) == 36, f"query execution id has shape {qid!r}"
    status = _query_state(ctx, role_athena, qid)
    assert status["State"] == "SUCCEEDED", f"the granted query ended {status!r}"
    execution = role_athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
    written = execution["ResultConfiguration"]["OutputLocation"]
    assert written == f"{granted_location}{qid}.csv", (
        f"the granted query wrote its results to {written!r}, expected the location it was given "
        f"followed by its execution id"
    )
    rows = _result_text(s3, written)
    assert rows == _ROWS, f"the granted query's result object holds {rows!r}, expected {_ROWS!r}"

    code, message, denied_rid = _refusal(
        lambda: role_athena.start_query_execution(QueryString=_QUERY, WorkGroup=denied_wg)
    )
    expected = (
        "AccessDeniedException",
        "You are not authorized to perform: athena:StartQueryExecution on the resource. After "
        "your AWS administrator or you have updated your permissions, please try again.",
    )
    assert (code, message) == expected, (
        f"the ungranted workgroup answered {(code, message)!r}, expected {expected!r}"
    )
    ran = athena.list_query_executions(WorkGroup=denied_wg).get("QueryExecutionIds", [])
    assert ran == [], f"the denied query still left executions in its workgroup: {ran!r}"

    records = _trail_records(ctx, ct, since, {granted_rid, denied_rid})
    granted, denied = records[granted_rid], records[denied_rid]
    for label, record in (("granted", granted), ("denied", denied)):
        head = (record.get("eventSource"), record.get("eventName"), record.get("readOnly"))
        assert head == ("athena.amazonaws.com", "StartQueryExecution", False), (
            f"the {label} record is {head!r}, expected an athena StartQueryExecution write"
        )
        who = record.get("userIdentity") or {}
        issuer = ((who.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
        assert (who.get("type"), who.get("arn"), issuer) == ("AssumedRole", session_arn, role_arn), (
            f"the {label} record names identity {who.get('type')!r} {who.get('arn')!r} issued "
            f"by {issuer!r}, expected the role session that made the call"
        )

    assert "errorCode" not in granted, (
        f"the granted call was audited with error {granted.get('errorCode')!r}"
    )
    assert (granted.get("requestParameters") or {}).get("workGroup") == granted_wg, (
        f"the granted record's requestParameters are {granted.get('requestParameters')!r}"
    )
    assert (granted.get("responseElements") or {}).get("queryExecutionId") == qid, (
        f"the granted record's responseElements are {granted.get('responseElements')!r}"
    )

    got = (
        denied.get("errorCode"),
        denied.get("errorMessage"),
        denied.get("requestParameters"),
        denied.get("responseElements"),
    )
    assert got == ("AccessDenied", message, None, None), (
        f"the denied call was audited as {got!r}, expected AccessDenied with the caller's message "
        f"and neither request parameters nor response elements"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
