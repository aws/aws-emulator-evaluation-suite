"""web-function-revision-with-an-asymmetric-or-absent-kms-key-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-function-revision-with-an-asymmetric-or-absent-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "lambda-web"]

_APP_JS = """
const http = require('http');
const bind = (process.env.AWS_LAMBDA_HTTP_ENDPOINT || '0.0.0.0:3000').split(':');
http.createServer((req, res) => {
  res.writeHead(200, {'content-type': 'text/plain'});
  res.end('revision served');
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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError("CreateWebFunctionRevision accepted a key it must refuse")


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-wfkeyspec-")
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
    bucket = ctx.unique_name("sim2real-xsvc-wfkeyspec-")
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
    key = "app.zip"
    version = s3.put_object(Bucket=bucket, Key=key, Body=_app_zip())["VersionId"]
    _on_cleanup(ctx, _teardown(
        lambda b=bucket, v=version: s3.delete_object(Bucket=b, Key=key, VersionId=v),
        "NoSuchKey", "NoSuchVersion",
    ))
    return bucket, key


def _key_policy(ctx, function_name: str) -> str:
    revisions = f"arn:aws:lambda:{ctx.region}:{ctx.account}:web-function/{function_name}/revision/*"
    return json.dumps({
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
    })


def _new_key(ctx, kms, function_name: str, key_retirements: list, **spec) -> str:
    arn = kms.create_key(
        Policy=_key_policy(ctx, function_name), Description=f"sim2real {CHECK}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec,
    )["KeyMetadata"]["Arn"]
    key_retirements.append(_teardown(
        lambda a=arn: _schedule_key_deletion(kms, KeyId=a, PendingWindowInDays=7),
        "NotFoundException",
    ))
    return arn


def _delete_function(lw, name: str) -> None:
    lw.delete_web_function(functionName=name)
    # Deletion finishes in the background and still reads the revisions' keys until it is gone.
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


def _revision_ids(lw, name: str) -> list[str]:
    pages = lw.get_paginator("list_web_function_revisions").paginate(functionName=name)
    return sorted(r["revisionId"] for page in pages for r in page["revisions"])


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A web function revision names only a symmetric encryption KMS key that exists: an RSA
    ENCRYPT_DECRYPT key and a key id the account never created are refused with a validation
    error and add no revision, while a symmetric key under the same policy is accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    key_retirements: list = []
    _on_cleanup(ctx, lambda: _retire_keys(key_retirements))
    lw = ctx.client("lambda-web")
    kms = ctx.client("kms")
    function_name = ctx.unique_name("sim2real-xsvc-wfkeyspec-")

    role_arn = _execution_role(ctx)
    bucket, key = _code_bucket(ctx)
    symmetric_arn = _new_key(ctx, kms, function_name, key_retirements=key_retirements)
    asymmetric_arn = _new_key(ctx, kms, function_name,
                              KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT", key_retirements=key_retirements)
    absent_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{uuid.uuid4()}"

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
                endpointConfig={"endpointName": "main", "endpointType": "HomeRegion",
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
    first_id = created["revision"]["revisionId"]
    first = _until_terminal(ctx, lw, function_name, first_id)
    assert first["state"] == "Active", (
        f"the initial revision reached {first['state']!r} ({first.get('stateReason')!r}), "
        f"expected Active")

    got = _refusal(lambda: lw.create_web_function_revision(
        functionName=function_name, kmsKeyArn=asymmetric_arn,
        buildConfig=build, serviceConfig=service))
    code, message = got
    assert code == "ValidationException" and "asymmetric" in message.lower(), (
        f"an RSA_2048 key was refused with {got!r}, expected ValidationException naming the "
        f"key as asymmetric")

    code, message = _refusal(lambda: lw.create_web_function_revision(
        functionName=function_name, kmsKeyArn=absent_arn,
        buildConfig=build, serviceConfig=service))
    # The message quotes the requested key between a fixed prefix and suffix.
    assert code == "ValidationException", (
        f"a key id the account never created was refused with {code!r}, expected "
        f"ValidationException")
    assert message.startswith("Key '") and message.endswith("' does not exist"), (
        f"a key id the account never created was refused with message {message!r}, expected "
        f"Key '<requested key>' does not exist")

    listed = _revision_ids(lw, function_name)
    assert listed == [first_id], (
        f"ListWebFunctionRevisions held {len(listed)} revision(s) after both refusals, "
        f"expected only the initial one")

    accepted = lw.create_web_function_revision(
        functionName=function_name, kmsKeyArn=symmetric_arn,
        buildConfig=build, serviceConfig=service)
    second_id = accepted["revisionId"]
    assert second_id != first_id, "the accepted revision reused the initial revision's id"
    second = _until_terminal(ctx, lw, function_name, second_id)
    assert second["state"] == "Active", (
        f"the symmetric-key revision reached {second['state']!r} "
        f"({second.get('stateReason')!r}), expected Active")
    assert second["kmsKeyArn"] == symmetric_arn, (
        "GetWebFunctionRevision named a different key than the symmetric one the revision was "
        f"created with: {second.get('kmsKeyArn')!r}")
    listed = _revision_ids(lw, function_name)
    assert listed == sorted([first_id, second_id]), (
        f"ListWebFunctionRevisions held {len(listed)} revision(s), expected the initial and the "
        f"symmetric-key revision")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
