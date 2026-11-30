"""web-function-revision-under-a-customer-managed-key-serves-without-kms-grants."""
from __future__ import annotations

import datetime
import hashlib
import io
import json
import time
import urllib.error
import urllib.request
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-function-revision-under-a-customer-managed-key-serves-without-kms-grants"
GROUP = "encryption"
SERVICES = ["kms", "lambda-web"]

_AUDIT_BUDGET_S = 900.0  # CloudTrail event history delivery, about 5 minutes on average
_REPLY = "served from an encrypted revision"
_APP_JS = """
const http = require('http');
const bind = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || '0.0.0.0:3000').split(':');
http.createServer((req, res) => {
  res.writeHead(200, {'content-type': 'text/plain'});
  res.end('%s');
}).listen(Number(bind[1]), bind[0]);
""" % _REPLY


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
    name = ctx.unique_name("sim2real-xsvc-wfnogrant-")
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
    bucket = ctx.unique_name("sim2real-xsvc-wfnogrant-")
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
    key = "site.zip"
    version = s3.put_object(Bucket=bucket, Key=key, Body=_app_zip())["VersionId"]
    _on_cleanup(ctx, _teardown(
        lambda b=bucket, v=version: s3.delete_object(Bucket=b, Key=key, VersionId=v),
        "NoSuchKey", "NoSuchVersion",
    ))
    return bucket, key


def _customer_key(ctx, kms, function_name: str, key_retirements: list) -> str:
    """A symmetric key whose policy alone lets Lambda decrypt this function's revisions."""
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
             "Condition": {"StringLike": {
                 "aws:SourceArn": revisions,
                 "kms:EncryptionContext:aws:lambda:WebFunctionRevisionArn": revisions}}},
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


def _signed_get(ctx, url: str) -> tuple[int, str]:
    """``(status, body)`` of a SigV4-signed GET; an HTTP error status is returned, not raised."""
    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    assert creds.access_key and creds.secret_key, "ctx.subprocess_env() carried no credentials"
    request = AWSRequest(method="GET", url=url,
                         headers={"X-Amz-Content-SHA256": hashlib.sha256(b"").hexdigest()})
    SigV4Auth(creds, "lambda", ctx.region).add_auth(request)
    try:
        with urllib.request.urlopen(urllib.request.Request(  # noqa: S310 - target-published URL
                url, method="GET", headers=dict(request.headers.items())), timeout=30) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _grants(kms, key_arn: str) -> list[dict]:
    grants, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_arn, **({"Marker": marker} if marker else {}))
        grants.extend(page.get("Grants", []))
        if not page.get("Truncated"):
            return grants
        marker = page["NextMarker"]


def _service_decrypts(ct, key_arn: str, revision_arn: str, since) -> list[dict]:
    """Event-history Decrypt records by the Lambda service principal on ``key_arn`` that carry
    ``revision_arn`` as encryption context and were neither a dry run nor an error."""
    found, token = [], None
    while True:
        kwargs = {"LookupAttributes": [{"AttributeKey": "EventName", "AttributeValue": "Decrypt"}],
                  "StartTime": since}
        if token:
            kwargs["NextToken"] = token
        page = ct.lookup_events(**kwargs)
        for raw in page.get("Events", []):
            event = json.loads(raw["CloudTrailEvent"])
            params = event.get("requestParameters") or {}
            context = params.get("encryptionContext") or {}
            if (event.get("eventSource") == "kms.amazonaws.com"
                    and key_arn in [r.get("ARN") for r in event.get("resources") or []]
                    and (event.get("userIdentity") or {}).get("type") == "AWSService"
                    and context.get("aws:lambda:WebFunctionRevisionArn") == revision_arn
                    and not params.get("dryRun") and not event.get("errorCode")):
                found.append(event)
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A web function revision encrypted with a customer managed key serves signed requests with
    access authorized by the key policy alone: the Lambda service principal decrypts with the key
    under the revision's encryption context, and no KMS grant appears on the key.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    lw = ctx.client("lambda-web")
    kms = ctx.client("kms")
    ct = ctx.client("cloudtrail")
    function_name = ctx.unique_name("sim2real-xsvc-wfnogrant-")

    role_arn = _execution_role(ctx)
    bucket, key = _code_bucket(ctx)
    key_arn = _customer_key(ctx, kms, function_name, key_retirements=key_retirements)
    assert _grants(kms, key_arn) == [], "a key created a moment ago already lists grants"

    revision_config = {
        "kmsKeyArn": key_arn,
        "buildConfig": {"codeConfig": {"s3Object": {"bucket": bucket, "key": key}},
                        "runtimeConfig": {"runtime": "nodejs24.x"}},
        "serviceConfig": {"executionRoleArn": role_arn},
    }
    since = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1)
    # A just-created execution role can be refused as not assumable until IAM propagates it.
    deadline = time.monotonic() + _budget(ctx, 90.0)
    for attempt in range(10):
        try:
            created = lw.create_web_function(
                functionName=function_name, revisionConfig=revision_config,
                endpointConfig={"endpointName": "web", "endpointType": "HomeRegion",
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
    revision_id = created["revision"]["revisionId"]

    deadline = time.monotonic() + _budget(ctx, 300.0)
    while True:
        endpoint = lw.get_web_function_endpoint(functionName=function_name, endpointName="web")
        if endpoint["state"] in ("Active", "Failed") or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert endpoint["state"] == "Active", (
        f"the endpoint reached {endpoint['state']!r} ({endpoint.get('stateReason')!r}), "
        f"expected Active")

    revision = lw.get_web_function_revision(functionName=function_name, revisionId=revision_id)
    assert revision["state"] == "Active", (
        f"the revision is {revision['state']!r} ({revision.get('stateReason')!r}), expected Active")
    assert revision["kmsKeyArn"] == key_arn, (
        f"the revision names key {revision.get('kmsKeyArn')!r}, not the customer managed key")

    url = ctx.endpoint_url(endpoint["domainName"])
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        status, body = _signed_get(ctx, url)
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, body) == (200, _REPLY), (
        f"a signed GET to the endpoint answered {status} {body[:200]!r}, expected 200 {_REPLY!r}")

    grants = _grants(kms, key_arn)
    assert grants == [], (
        f"ListGrants returned {len(grants)} grant(s) on the revision's key after it served "
        f"traffic, operations {[g.get('Operations') for g in grants]!r}; expected none")

    # Event history shows the key was really used for this revision; the wait for it also lets
    # a grant created late reach the key's grant list before the second read.
    deadline = time.monotonic() + _budget(ctx, _AUDIT_BUDGET_S)
    pause = 2.0
    while True:
        decrypts = _service_decrypts(ct, key_arn, revision["revisionArn"], since)
        if decrypts or time.monotonic() > deadline:
            break
        # LookupEvents is rate limited per account, so the wait backs off.
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    assert decrypts, (
        "no Decrypt by the Lambda service principal under the revision's encryption context "
        "reached the key's event history, so the key was never shown to be used")

    grants = _grants(kms, key_arn)
    assert grants == [], (
        f"ListGrants returned {len(grants)} grant(s) on the revision's key once its Decrypt was "
        f"recorded, operations {[g.get('Operations') for g in grants]!r}; expected none")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
