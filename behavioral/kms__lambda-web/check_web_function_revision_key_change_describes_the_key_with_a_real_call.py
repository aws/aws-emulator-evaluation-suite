"""web-function-revision-key-change-describes-the-key-with-a-real-call."""
from __future__ import annotations

import datetime
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-function-revision-key-change-describes-the-key-with-a-real-call"
GROUP = "encryption"
SERVICES = ["kms", "lambda-web"]

_AUDIT_BUDGET_S = 900.0  # CloudTrail event history delivery, about 5 minutes on average
_APP_JS = """
const http = require('http');
const bind = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || '0.0.0.0:3000').split(':');
http.createServer((req, res) => {
  res.writeHead(200, {'content-type': 'text/plain'});
  res.end('rekeyed');
}).listen(Number(bind[1]), bind[0]);
"""


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _retire_keys(queue: list) -> None:
    """Retire the queued keys, newest first, as run()'s first-registered and so last teardown.

    The first failure stops the rest, leaving their keys enabled.
    """
    while queue:
        queue.pop()()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s: float) -> float:
    """A wait no longer than ``cap_s`` and never past the check's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _app_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("index.js", _APP_JS)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-wfrekey-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    _on_cleanup(ctx, _teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _code_bucket(ctx) -> tuple[str, str]:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-wfrekey-")
    args = {"Bucket": bucket}
    # CreateBucket refuses an explicit LocationConstraint in us-east-1 only.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    _on_cleanup(ctx, _teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    key = "bundle.zip"
    version = s3.put_object(Bucket=bucket, Key=key, Body=_app_zip())["VersionId"]
    _on_cleanup(ctx, _teardown(
        lambda b=bucket, v=version: s3.delete_object(Bucket=b, Key=key, VersionId=v),
        "NoSuchKey", "NoSuchVersion",
    ))
    return bucket, key


def _customer_key(ctx, kms, function_name: str, key_retirements: list) -> str:
    revisions = f"arn:aws:lambda:{ctx.region}:{ctx.account}:web-function/{function_name}/revision/*"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LambdaDecryptsThisFunctionsRevisions", "Effect": "Allow",
             "Principal": {"Service": "lambda.amazonaws.com"},
             "Action": "kms:Decrypt", "Resource": "*",
             "Condition": {"StringLike": {"aws:SourceArn": revisions}}},
        ],
    }
    arn = kms.create_key(
        Policy=json.dumps(policy), Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    key_retirements.append(_teardown(
        lambda a=arn: _schedule_key_deletion(kms, KeyId=a, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return arn


def _delete_function(lw, name: str) -> None:
    lw.delete_web_function(functionName=name)
    # Deletion finishes in the background and still reads the revision's key until it is gone.
    lw.get_waiter("web_function_deleted").wait(
        functionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _until_terminal(ctx, lw, name: str, revision_id: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 300.0)
    while True:
        rev = lw.get_web_function_revision(functionName=name, revisionId=revision_id)
        if rev["state"] in ("Active", "Failed"):
            return rev
        if time.monotonic() > deadline:
            raise AssertionError(f"revision stayed {rev['state']!r} until the wait ran out")
        time.sleep(2)


def _key_events(ct, key_arn: str, since) -> list[dict]:
    """The DescribeKey and Decrypt records naming ``key_arn`` in event history since ``since``."""
    events = []
    for name in ("DescribeKey", "Decrypt"):
        token = None
        while True:
            kwargs = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": name}],
                      "StartTime": since}
            if token:
                kwargs["NextToken"] = token
            page = ct.lookup_events(**kwargs)
            for raw in page.get("Events", []):
                event = json.loads(raw["CloudTrailEvent"])
                if (event.get("eventSource") == "kms.amazonaws.com"
                        and key_arn in [r.get("ARN") for r in event.get("resources") or []]):
                    events.append(event)
            token = page.get("NextToken")
            if not token:
                break
    return events


def _summary(events: list[dict]) -> list[tuple]:
    return sorted((e.get("eventName"), e.get("userIdentity", {}).get("type"),
                   e.get("errorCode"), (e.get("requestParameters") or {}).get("dryRun"))
                  for e in events)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Moving a web function to a customer managed key makes Lambda describe that key as the
    caller with a real DescribeKey, recorded with no dry-run flag and no error, beside the
    service principal's dry-run Decrypt probe that KMS answers with DryRunOperationException.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    lw = ctx.client("lambda-web")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    function_name = ctx.unique_name("sim2real-xsvc-wfrekey-")

    role_arn = _execution_role(ctx)
    bucket, key = _code_bucket(ctx)
    key_arn = _customer_key(ctx, kms, function_name, key_retirements=key_retirements)
    build = {"codeConfig": {"s3Object": {"bucket": bucket, "key": key}},
             "runtimeConfig": {"runtime": "nodejs24.x"}}
    service = {"executionRoleArn": role_arn}

    # A just-created execution role can be refused as not assumable until IAM propagates it.
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            created = lw.create_web_function(
                functionName=function_name,
                revisionConfig={"buildConfig": build, "serviceConfig": service},
                endpointConfig={"endpointName": "app", "endpointType": "HomeRegion",
                                "authType": "IamAuth"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            text = exc.response["Error"].get("Message", "").lower()
            if (exc.response["Error"]["Code"] != "ValidationException" or "role" not in text
                    or attempt == 9 or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 10))
    _on_cleanup(ctx, _teardown(lambda n=function_name: _delete_function(lw, n),
                             "ResourceNotFoundException"))
    first = _until_terminal(ctx, lw, function_name, created["revision"]["revisionId"])
    assert first["state"] == "Active" and not first.get("kmsKeyArn"), (
        f"the initial revision is {first['state']!r} naming key {first.get('kmsKeyArn')!r}, "
        f"expected Active under the AWS owned key")

    # Only the rekey below uses the key; the margin covers clock skew against event times.
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=30)
    rekeyed = lw.create_web_function_revision(
        functionName=function_name, kmsKeyArn=key_arn, buildConfig=build, serviceConfig=service)
    second = _until_terminal(ctx, lw, function_name, rekeyed["revisionId"])
    assert second["state"] == "Active" and second.get("kmsKeyArn") == key_arn, (
        f"the rekeyed revision is {second['state']!r} naming key {second.get('kmsKeyArn')!r}, "
        f"expected Active under the customer managed key")

    def described(evts):
        return [e for e in evts if e.get("eventName") == "DescribeKey"
                and e.get("userIdentity", {}).get("arn") == caller_arn
                and e.get("userIdentity", {}).get("invokedBy") == "lambda.amazonaws.com"]

    def probed(evts):
        return [e for e in evts if e.get("eventName") == "Decrypt"
                and e.get("userIdentity", {}).get("type") == "AWSService"
                and (e.get("requestParameters") or {}).get("dryRun") is True
                and ((e.get("requestParameters") or {}).get("encryptionContext") or {}).get(
                    "aws:lambda:WebFunctionRevisionArn") == second["revisionArn"]]

    deadline = time.monotonic() + _budget(ctx, _AUDIT_BUDGET_S)
    pause = 2.0
    while True:
        events = _key_events(ct, key_arn, since)
        if (described(events) and probed(events)) or time.monotonic() > deadline:
            break
        # LookupEvents is rate limited per account, so the wait backs off rather than hammering it.
        time.sleep(pause)
        pause = min(pause * 2, 60.0)

    describes = described(events)
    assert describes, (
        f"no DescribeKey by the caller via Lambda reached the key's event history; "
        f"events seen {_summary(events)!r}")
    flagged = [e for e in describes if (e.get("requestParameters") or {}).get("dryRun")
               or e.get("errorCode")]
    assert not flagged, (
        f"Lambda's DescribeKey was recorded as a dry run or an error: {_summary(flagged)!r}")
    probes = probed(events)
    assert probes, (
        f"no dry-run Decrypt by the Lambda service principal reached the key's event history; "
        f"events seen {_summary(events)!r}")
    codes = sorted({e.get("errorCode") for e in probes})
    assert codes == ["DryRunOperationException"], (
        f"the service principal's dry-run Decrypt carried error codes {codes!r}, "
        f"expected only DryRunOperationException")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
