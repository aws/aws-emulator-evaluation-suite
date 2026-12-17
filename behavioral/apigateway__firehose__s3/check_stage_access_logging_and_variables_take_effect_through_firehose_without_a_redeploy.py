"""stage-access-logging-and-variables-take-effect-through-firehose-without-a-redeploy."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-access-logging-and-variables-take-effect-through-firehose-without-a-redeploy"
GROUP = "access-logging"
SERVICES = ["apigateway", "firehose", "s3"]

_STAGE = "edge"
_SESSION = "sim2real-logger"
_PREFIX = "alog/"
_FORMAT = json.dumps({"rid": "$context.requestId", "status": "$context.status",
                      "path": "$context.resourcePath", "stage": "$context.stage"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _paced(fn, **kwargs):
    """Call ``fn`` and wait out API Gateway's request pacing, at most eight tries."""
    pause = 2.0
    for attempt in range(8):
        try:
            return fn(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 150.0))


def _until(read, done, *, budget_s: float, what: str, pause_s: float = 2.0):
    """Poll ``read()`` until ``done`` holds on it; raise naming the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}; last={last!r}")
        time.sleep(pause_s)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _stream_state(firehose, name: str) -> str:
    try:
        return firehose.describe_delivery_stream(
            DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _delete_stream(ctx, firehose, name: str) -> None:
    firehose.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    _until(lambda: _stream_state(firehose, name), lambda s: s == "GONE",
           budget_s=_budget(ctx, 240), what=f"delivery stream {name} to be deleted")


def _role(ctx, iam, principal: dict, label: str, condition: dict | None = None) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    arn = iam.create_role(
        RoleName=name, Tags=[{"Key": "sim2real", "Value": CHECK}],
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return name, arn


def _grant(ctx, iam, role: str, policy: str, statements: list[dict]) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy),
                             "NoSuchEntity"))


def _assume(sts, role_arn: str) -> Credentials:
    # A new role's trust has no readiness signal; a bounded AccessDenied retry covers it.
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _get(ctx, url: str, creds: Credentials) -> tuple[int, str, str]:
    """(status, body, request id) of a SigV4-signed GET."""
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    request = urllib.request.Request(url, method="GET", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(request, timeout=20) as resp:
            return resp.status, resp.read().decode(), resp.headers.get("x-amzn-RequestId", "")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode(), exc.headers.get("x-amzn-RequestId", "")


def _marker(answer) -> str | None:
    status, body, _ = answer
    if status != 200:
        return None
    try:
        return json.loads(body).get("marker")
    except ValueError:
        return None


def _log_records(s3, bucket: str) -> list[dict]:
    """Every JSON access-log record delivered under the prefix; records arrive concatenated."""
    records: list[dict] = []
    decoder = json.JSONDecoder()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=_PREFIX):
        for obj in page.get("Contents", []):
            text = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read().decode()
            pos = 0
            while True:
                while pos < len(text) and text[pos].isspace():
                    pos += 1
                if pos >= len(text):
                    break
                record, pos = decoder.raw_decode(text, pos)
                records.append(record)
    return records


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A stage update alone, with no new deployment, changes a served stage variable and starts
    access logging to a Firehose stream whose S3 delivery holds a line for each request the stage
    serves once logging is live.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-logging-to-kinesis.html
    """
    try:
        _body(ctx)
    finally:
        # Deleting a delivery stream takes longer than the post-check cleanup allows.
        ctx.run_cleanups()


def _body(ctx) -> None:
    apigw = ctx.client("apigateway")
    firehose = ctx.client("firehose")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    sts = ctx.client("sts")

    bucket = ctx.unique_name("sim2real-xsvc-alog-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    bucket_arn = f"arn:aws:s3:::{bucket}"

    writer, writer_arn = _role(ctx, iam, {"Service": "firehose.amazonaws.com"}, "fhwriter",
                               {"StringEquals": {"sts:ExternalId": ctx.account}})
    _grant(ctx, iam, writer, "deliver-to-own-bucket", [
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket",
                                       "s3:ListBucketMultipartUploads"], "Resource": bucket_arn},
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:AbortMultipartUpload"],
         "Resource": f"{bucket_arn}/*"},
    ])

    stream = "amazon-apigateway-" + ctx.unique_name("sim2real-")
    destination = {"RoleARN": writer_arn, "BucketARN": bucket_arn, "Prefix": _PREFIX,
                   "ErrorOutputPrefix": "failed/",
                   "BufferingHints": {"SizeInMBs": 1, "IntervalInSeconds": 0}}
    for attempt in range(10):
        try:
            stream_arn = firehose.create_delivery_stream(
                DeliveryStreamName=stream, DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration=destination,
                Tags=[{"Key": "sim2real", "Value": CHECK}])["DeliveryStreamARN"]
            break
        except ClientError as exc:
            # The writer role's trust is not yet visible to Firehose; retry, bounded.
            if exc.response["Error"]["Code"] != "InvalidArgumentException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_stream(ctx, firehose, stream),
                             "ResourceNotFoundException"))

    api = _paced(apigw.create_rest_api, name=ctx.unique_name("sim2real-xsvc-alog-"),
                 tags={"sim2real": CHECK}, endpointConfiguration={"types": ["REGIONAL"]})
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: _paced(apigw.delete_rest_api, restApiId=api_id),
                             "NotFoundException"))
    res_id = _paced(apigw.create_resource, restApiId=api_id, parentId=api["rootResourceId"],
                    pathPart="probe")["id"]
    method = {"restApiId": api_id, "resourceId": res_id, "httpMethod": "GET"}
    _paced(apigw.put_method, authorizationType="AWS_IAM", **method)
    _paced(apigw.put_integration, type="MOCK",
           requestTemplates={"application/json": '{"statusCode": 200}'}, **method)
    _paced(apigw.put_method_response, statusCode="200", **method)
    _paced(apigw.put_integration_response, statusCode="200", **method,
           responseTemplates={"application/json": '{"marker": "$stageVariables.marker"}'})
    first, second = ctx.unique_name("m1-"), ctx.unique_name("m2-")
    deployment = _paced(apigw.create_deployment, restApiId=api_id, stageName=_STAGE,
                        variables={"marker": first})["id"]

    caller, caller_arn = _role(ctx, iam, {"AWS": f"arn:aws:iam::{ctx.account}:root"}, "alogcaller")
    _grant(ctx, iam, caller, "invoke-own-api", [
        {"Effect": "Allow", "Action": "execute-api:Invoke",
         "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"}])
    creds = _assume(sts, caller_arn)
    url = f"{ctx.rest_api_url(api_id, _STAGE)}/probe"
    _until(lambda: _get(ctx, url, creds), lambda a: _marker(a) == first,
           budget_s=_budget(ctx, 240), what="the stage to serve the first marker")

    state = _until(lambda: _stream_state(firehose, stream), lambda s: s in ("ACTIVE", "CREATING_FAILED"),
                   budget_s=_budget(ctx, 300), what="the delivery stream to become active")
    assert state == "ACTIVE", f"the delivery stream ended {state!r}"

    _paced(apigw.update_stage, restApiId=api_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/accessLogSettings/destinationArn", "value": stream_arn},
        {"op": "replace", "path": "/accessLogSettings/format", "value": _FORMAT},
        {"op": "replace", "path": "/variables/marker", "value": second},
    ])
    # Every request from here on may be logged, so each one's request id is kept.
    sent: set[str] = set()

    def served():
        answer = _get(ctx, url, creds)
        sent.add(answer[2])
        return answer

    _until(served, lambda a: _marker(a) == second,
           budget_s=_budget(ctx, 240), what="the stage to serve the updated marker")

    # Keep serving requests until the first access-log line lands in the bucket.
    def serve_and_read() -> list[dict]:
        status, _, rid = served()
        assert status == 200 and rid, f"the stage answered {status} with request id {bool(rid)}"
        return _log_records(s3, bucket)

    # poll-interval: each read lists and fetches the bucket; Firehose delivers in batches.
    _until(serve_and_read, bool, budget_s=_budget(ctx, 360), what="a first access-log record",
           pause_s=5.0)

    # Once logging is live, every further request served is delivered.
    later = set()
    for _ in range(2):
        status, _, rid = served()
        assert status == 200 and rid, f"the stage answered {status} with request id {bool(rid)}"
        later.add(rid)
    # poll-interval: each read lists and fetches the bucket; Firehose delivers in batches.
    records = _until(lambda: _log_records(s3, bucket),
                     lambda rs: later <= {r.get("rid") for r in rs},
                     budget_s=_budget(ctx, 300), what="both later requests' log records",
                     pause_s=5.0)

    logged = {r.get("rid") for r in records}
    assert logged <= sent, f"{len(logged - sent)} logged request id(s) were never sent by this check"
    for record in records:
        if record.get("rid") in later:
            assert (record.get("status"), record.get("path"), record.get("stage")) == (
                "200", "/probe", _STAGE), f"an access-log record reads {record!r}"

    deployments = [d["id"] for d in apigw.get_deployments(restApiId=api_id)["items"]]
    assert deployments == [deployment], (
        f"the API holds {len(deployments)} deployment(s); the stage update must not add one")
    staged = apigw.get_stage(restApiId=api_id, stageName=_STAGE)
    assert staged["deploymentId"] == deployment, "the stage moved to another deployment"
    assert staged["accessLogSettings"]["destinationArn"] == stream_arn, (
        "the stage does not read back the delivery stream as its access-log destination")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
