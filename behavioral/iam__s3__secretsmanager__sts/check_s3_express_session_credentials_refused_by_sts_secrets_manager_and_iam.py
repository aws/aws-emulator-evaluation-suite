"""s3-express-session-credentials-refused-by-sts-secrets-manager-and-iam."""
from __future__ import annotations

import datetime
import re
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-express-session-credentials-refused-by-sts-secrets-manager-and-iam"
GROUP = "auth"
SERVICES = ["iam", "s3", "secretsmanager", "sts"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
# Directory buckets are Zonal: one Availability Zone id per Region that offers S3 Express One Zone.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
}
_TOKEN_INVALID = "The security token included in the request is invalid."
_SECRET_ARN = re.compile(r"^arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[A-Za-z0-9/_+=.@-]+-[A-Za-z0-9]{6}$")
_KEY_ID = re.compile(r"^[A-Z0-9]{16,128}$")
_CALLER_ARN = re.compile(r"^arn:aws:(iam|sts)::\d{12}:[A-Za-z0-9+=,.@_/-]+$")


def _refusal(fn):
    """``(code, message, http_status)`` of the refused call; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    keys = sorted(result) if isinstance(result, dict) else type(result).__name__
    raise AssertionError(f"S3 Express session credentials were accepted; response keys {keys!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(objects, control, bucket):
    """Delete every object in the directory bucket, then the bucket itself."""
    for page in objects.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            objects.delete_object(Bucket=bucket, Key=obj["Key"])
    control.delete_bucket(Bucket=bucket)


def _session_signed_s3(ctx, session):
    """An S3 client that signs Zonal requests with the session's keys and sends its token in
    x-amz-s3session-token, the header Zonal endpoint calls read it from."""
    client = ctx.client(
        "s3",
        creds={
            "aws_access_key_id": session["AccessKeyId"],
            "aws_secret_access_key": session["SecretAccessKey"],
        },
        config=Config(s3={"disable_s3_express_session_auth": True}),
    )

    def add_session_token(request, **_):
        request.headers["x-amz-s3session-token"] = session["SessionToken"]

    client.meta.events.register("before-sign.s3", add_session_token)
    return client


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "plane:control",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """Keys from S3 CreateSession sign Zonal object calls on their own directory bucket, but STS,
    Secrets Manager and IAM refuse them as an invalid security token and return nothing.
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone id known for region {ctx.region!r}"

    sts = ctx.client("sts")
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    objects = ctx.client("s3")

    me = sts.get_caller_identity()
    assert _CALLER_ARN.match(me["Arn"]), f"caller ARN has an unexpected shape: {me['Arn'][:12]!r}..."
    assert me["Account"] == ctx.account, "GetCallerIdentity named another account than the caller's"

    secret_name = ctx.unique_name("sim2real-xsvc-sxs-")
    secret_value = f"value-{uuid.uuid4().hex}"
    created = sm.create_secret(Name=secret_name, SecretString=secret_value, Tags=_LABEL)
    ctx.on_cleanup(
        _teardown(
            lambda: sm.delete_secret(SecretId=secret_name, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    assert _SECRET_ARN.match(created["ARN"]), f"CreateSecret ARN shape: {created['ARN'][-20:]!r}"
    version = created["VersionId"]

    owned = sm.get_secret_value(SecretId=secret_name)
    assert owned["SecretString"] == secret_value, "the owner read back a different secret value"
    listed = iam.list_users(MaxItems=1)
    assert isinstance(listed["Users"], list), f"ListUsers returned {type(listed['Users'])!r}"

    bucket = f"{ctx.unique_name('sim2real-xsvc-sxs-').lower()}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(
        _teardown(lambda: _empty_and_delete_bucket(objects, control, bucket), "NoSuchBucket")
    )

    session = objects.create_session(Bucket=bucket)["Credentials"]
    assert _KEY_ID.match(session["AccessKeyId"]), "CreateSession AccessKeyId has an unexpected shape"
    assert session["SecretAccessKey"] and session["SessionToken"], "CreateSession left a key part empty"
    now = datetime.datetime.now(datetime.timezone.utc)
    assert session["Expiration"] > now, f"session expired at creation: {session['Expiration']!r}"
    creds = {
        "aws_access_key_id": session["AccessKeyId"],
        "aws_secret_access_key": session["SecretAccessKey"],
        "aws_session_token": session["SessionToken"],
    }

    zonal = _session_signed_s3(ctx, session)
    body = f"payload-{uuid.uuid4().hex}".encode()
    zonal.put_object(Bucket=bucket, Key="before.txt", Body=body)
    got = zonal.get_object(Bucket=bucket, Key="before.txt")["Body"].read()
    assert got == body, f"session-signed GetObject returned {len(got)} bytes, wrote {len(body)}"

    refused = _refusal(lambda: ctx.client("sts", creds=creds).get_caller_identity())
    assert refused == ("InvalidClientTokenId", _TOKEN_INVALID, 403), (
        f"STS GetCallerIdentity with S3 session keys answered {refused!r}"
    )
    refused = _refusal(
        lambda: ctx.client("secretsmanager", creds=creds).get_secret_value(SecretId=secret_name)
    )
    assert refused == ("UnrecognizedClientException", _TOKEN_INVALID, 400), (
        f"Secrets Manager GetSecretValue with S3 session keys answered {refused!r}"
    )
    refused = _refusal(lambda: ctx.client("iam", creds=creds).list_users(MaxItems=1))
    assert refused == ("InvalidClientTokenId", _TOKEN_INVALID, 403), (
        f"IAM ListUsers with S3 session keys answered {refused!r}"
    )

    after = sm.get_secret_value(SecretId=secret_name)
    assert after["SecretString"] == secret_value, "the secret value changed after the refused read"
    assert after["VersionId"] == version, "the secret gained a version after the refused read"
    ids, token = [], None
    while True:
        page = sm.list_secret_version_ids(
            SecretId=secret_name, **({"NextToken": token} if token else {})
        )
        ids += [v["VersionId"] for v in page["Versions"]]
        token = page.get("NextToken")
        if not token:
            break
    assert ids == [version], f"the secret holds {len(ids)} versions after the refused read, not 1"

    zonal.put_object(Bucket=bucket, Key="after.txt", Body=body)
    got = zonal.get_object(Bucket=bucket, Key="after.txt")["Body"].read()
    assert got == body, "the session keys stopped serving their own bucket after the refusals"
    again = sts.get_caller_identity()
    assert again["Arn"] == me["Arn"], "the caller's own identity changed across the refused calls"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
