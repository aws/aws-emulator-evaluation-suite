"""create-web-function-code-version-id-over-1024-characters-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-web-function-code-version-id-over-1024-characters-rejected"
GROUP = "validation"
SERVICES = ["lambda-web"]

_APP = """
const http = require('http');
const where = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || '127.0.0.1:8080').split(':');
http.createServer((_req, res) => { res.end('endpoint-name probe'); })
  .listen(Number(where[1]), where[0]);
"""


def _cap(ctx, wanted_s: float) -> float:
    """A wait's ceiling: ``wanted_s``, never past the run's remaining time less a margin."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {got!r}")


def _delete_function_and_wait(ctx, lw, name: str) -> None:
    """Delete the web function, then read it until it is gone so its role outlives it."""
    try:
        lw.delete_web_function(functionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        try:
            lw.get_web_function(functionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"web function {name!r} still readable after its delete")
        time.sleep(2)


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-lwvi-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    return arn


def _code_bucket(ctx, s3) -> tuple:
    """(bucket, version) of the server zip, readable by the Lambda service for this account."""
    bucket = ctx.unique_name("sim2real-behav-lwvi-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    # Lambda reads the code by reference, which requires a versioned bucket.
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
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("index.js", _APP)
    version = s3.put_object(Bucket=bucket, Key="app.zip", Body=archive.getvalue())["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda b=bucket, v=version: s3.delete_object(Bucket=b, Key="app.zip", VersionId=v),
        "NoSuchKey", "NoSuchVersion",
    ))
    return bucket, version


def _create(ctx, lw, request: dict) -> dict:
    """CreateWebFunction, retried a bounded number of times while its new role or policy settles."""
    delay = 2.0
    for attempt in range(8):
        try:
            return lw.create_web_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            text = err["Message"].lower()
            # A new role, or a new bucket policy for the Lambda principal, is not seen at once.
            settling = err["Code"] == "ValidationException" and (
                "role" in text or "bucket policy" in text
            )
            if not settling or attempt == 7 or ctx.time_left() is not None and ctx.time_left() < 30:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _captured_revision_id(ctx, created: dict, function_name: str) -> str:
    """The create's revision id, once it and the function and revision ARNs have their shapes."""
    function_arn = created["functionArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":web-function/{re.escape(function_name)}",
        function_arn,
    ), f"the create answered functionArn {function_arn!r}"
    revision_id = created["revision"]["revisionId"]
    assert isinstance(revision_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,256}", revision_id), (
        f"the create answered revisionId {revision_id!r}"
    )
    revision_arn = created["revision"]["revisionArn"]
    assert revision_arn == f"{function_arn}/revision/{revision_id}", (
        f"the create answered revisionArn {revision_arn!r} for revision {revision_id!r}"
    )
    return revision_id


def _wait_revision_settled(ctx, lw, name: str, revision_id: str) -> dict:
    """GetWebFunctionRevision once the revision leaves Pending."""
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        got = lw.get_web_function_revision(functionName=name, revisionId=revision_id)
        if got["state"] in ("Active", "Failed"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"revision {revision_id!r} still {got['state']!r} at the deadline")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateWebFunction refuses an s3Object versionId of 1025 characters with a length
    ValidationException, creates nothing, and builds from the object's real version id.

    Reference: https://docs.aws.amazon.com/boto3/latest/reference/services/lambda-web/client/create_web_function.html
    """
    lw = ctx.client("lambda-web")
    role_arn = _execution_role(ctx, ctx.client("iam"))
    bucket, version = _code_bucket(ctx, ctx.client("s3"))
    function_name = ctx.unique_name("sim2real-behav-lwvi-fn-")

    def request(version_id: str) -> dict:
        return {
            "functionName": function_name,
            "revisionConfig": {
                "buildConfig": {
                    "codeConfig": {"s3Object": {
                        "bucket": bucket, "key": "app.zip", "versionId": version_id,
                    }},
                    "runtimeConfig": {"runtime": "nodejs24.x"},
                },
                "serviceConfig": {"executionRoleArn": role_arn},
            },
            "endpointConfig": {"endpointName": "web", "endpointType": "HomeRegion",
                               "authType": "IamAuth"},
            "tags": {"sim2real": CHECK},
        }

    # Registered before any create so a wrongly accepted request is still deleted.
    ctx.on_cleanup(lambda: _delete_function_and_wait(ctx, lw, function_name))

    refused = "v" * 1025
    code, message = _refusal(lambda: lw.create_web_function(**request(refused)))
    assert code == "ValidationException", (
        f"a 1025-character versionId gave {code!r} ({message!r}), expected ValidationException"
    )
    assert message == (
        f"1 validation error detected: Value '{refused}' "
        "at 'revisionConfig.buildConfig.codeConfig.s3Object.versionId' "
        "failed to satisfy constraint: Member must have length less than or equal to 1024"
    ), f"unexpected message for a 1025-character versionId: {message!r}"

    absent, _ = _refusal(lambda: lw.get_web_function(functionName=function_name))
    assert absent == "ResourceNotFoundException", (
        f"after the refused create GetWebFunction answered {absent!r}, expected not-found"
    )

    accepted = version
    created = _create(ctx, lw, request(accepted))
    revision_id = _captured_revision_id(ctx, created, function_name)
    revision = _wait_revision_settled(ctx, lw, function_name, revision_id)
    assert revision["state"] == "Active", (
        f"the revision built with the legal value reached {revision['state']!r}: "
        f"{revision.get('stateReason')!r}"
    )
    stored = revision["buildConfig"]["codeConfig"]["s3Object"]
    assert stored.get("versionId") == version, (
        f"the revision stored versionId {stored.get('versionId')!r}, expected the object's version"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
