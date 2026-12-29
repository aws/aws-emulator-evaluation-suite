"""create-web-function-endpoint-region-off-its-pattern-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-web-function-endpoint-region-off-its-pattern-rejected"
GROUP = "function-endpoints"
SERVICES = ["lambda-web"]

_APP_JS = """
const http = require('http');
const [h, p] = process.env.AWS_LAMBDA_HTTP_ENDPOINT.split(':');
http.createServer((_req, res) => { res.end('region-bound'); }).listen(Number(p), h);
"""


def _deploy_zip() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.js", _APP_JS)
    return raw.getvalue()


def _cap(ctx, wanted_s: float) -> float:
    """A wait's deadline: wanted_s, kept inside what the runner has left."""
    left = ctx.time_left()
    return wanted_s if left is None else max(5.0, min(wanted_s, left - 10.0))


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn()`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _delete_and_wait(ctx, lw, name: str) -> None:
    """Delete the function and wait until a read no longer finds it, so its role and code outlive it."""
    try:
        lw.delete_web_function(functionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _cap(ctx, 240.0)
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


def _drop_log_groups(ctx, logs, group: str) -> None:
    """Delete the function's log groups until consecutive reads find neither of them."""
    names = (group, f"{group}.local")
    deadline = time.monotonic() + _cap(ctx, 60.0)
    clean = 0
    while clean < 3:
        found = [g["logGroupName"] for g in
                 logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                 if g["logGroupName"] in names]
        clean = 0 if found else clean + 1
        for name in found:
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log groups {found!r} keep reappearing")
            time.sleep(2)


def _role_and_code(ctx) -> tuple[str, str]:
    """An execution role Lambda can assume and a versioned bucket holding the app package."""
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    role = ctx.unique_name("sim2real-behav-lwr-role-")
    bucket = ctx.unique_name("sim2real-behav-lwr-code-").lower()
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"Service": "lambda.amazonaws.com"},
    }]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_undo(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": ["s3:GetObject", "s3:GetObjectVersion"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}))
    version = s3.put_object(Bucket=bucket, Key="app.zip", Body=_deploy_zip())["VersionId"]
    ctx.on_cleanup(_undo(
        lambda: s3.delete_object(Bucket=bucket, Key="app.zip", VersionId=version),
        "NoSuchKey", "NoSuchVersion",
    ))
    return role_arn, bucket


def _create(ctx, lw, request: dict) -> dict:
    """CreateWebFunction, retried while a new execution role is not yet assumable by Lambda."""
    deadline = time.monotonic() + _cap(ctx, 60.0)
    for attempt in range(9):
        try:
            return lw.create_web_function(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            text = err.get("Message", "").lower()
            if (err["Code"] != "ValidationException" or "role" not in text
                    or time.monotonic() > deadline):
                raise
        time.sleep(min(2.0 ** attempt, 8.0))
    raise AssertionError("the execution role never became assumable by Lambda")


def _wait_active(ctx, lw, name: str, revision: str) -> dict:
    """GetWebFunctionRevision once the revision is Active or Failed."""
    deadline = time.monotonic() + _cap(ctx, 180.0)
    while True:
        rev = lw.get_web_function_revision(functionName=name, revisionId=revision)
        if rev["state"] in ("Active", "Failed"):
            return rev
        if time.monotonic() > deadline:
            raise AssertionError(f"revision of {name!r} still {rev['state']!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateWebFunction takes a HomeRegion endpoint's Region code, which ListWebFunctionEndpoints
    returns, and refuses it in upper case or without its number suffix as off the Region pattern.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/web-functions-configuration.html
    """
    lw = ctx.client("lambda-web")
    logs = ctx.client("logs")
    role_arn, bucket = _role_and_code(ctx)

    def request(name: str, **service) -> dict:
        return {
            "functionName": name,
            "revisionConfig": {
                "buildConfig": {
                    "codeConfig": {"s3Object": {"bucket": bucket, "key": "app.zip"}},
                    "runtimeConfig": {"runtime": "nodejs24.x"},
                },
                "serviceConfig": {"executionRoleArn": role_arn, **service},
            },
            "endpointConfig": {"endpointName": "main", "endpointType": "HomeRegion",
                               "authType": "IamAuth"},
            "tags": {"sim2real": CHECK},
        }

    kept = ctx.unique_name("sim2real-behav-lwr-")
    ctx.on_cleanup(lambda: _drop_log_groups(ctx, logs, f"/aws/lambda/web/{kept}"))
    accepted = request(kept)
    accepted["endpointConfig"]["regions"] = [ctx.region]
    made = _create(ctx, lw, accepted)
    ctx.on_cleanup(lambda: _delete_and_wait(ctx, lw, kept))
    arn_tail = f":lambda:{ctx.region}:{ctx.account}:web-function/{kept}"
    assert made["functionArn"].startswith("arn:") and made["functionArn"].endswith(arn_tail), (
        f"the function ARN has the form {made['functionArn'].replace(ctx.account, '<account>')!r}"
    )
    arn_prefix = made["functionArn"][: -len(kept)]
    rev = _wait_active(ctx, lw, kept, made["revision"]["revisionId"])
    assert rev["state"] == "Active", f"the function's revision is {rev['state']!r}"
    endpoints = lw.list_web_function_endpoints(functionName=kept)
    summary = [(e["endpointName"], e["regions"]) for e in endpoints["endpoints"]]
    assert summary == [("main", [ctx.region])], f"ListWebFunctionEndpoints returned {summary!r}"
    assert "nextToken" not in endpoints, "a one-endpoint function listed a further page"

    no_suffix = ctx.region.rstrip("0123456789").rstrip("-")
    assert no_suffix and no_suffix != ctx.region, f"{ctx.region!r} has no number suffix to drop"
    for bad_region in (ctx.region.upper(), no_suffix):
        refused_name = ctx.unique_name("sim2real-behav-lwr-")
        ctx.on_cleanup(lambda n=refused_name: _delete_and_wait(ctx, lw, n))
        rejected = request(refused_name)
        rejected["endpointConfig"]["regions"] = [bad_region]
        code, message = _refused(lambda r=rejected: lw.create_web_function(**r))
        assert (code, message) == ("ValidationException", (
            f"1 validation error detected: Value '[{bad_region}]' at 'endpointConfig.regions' "
            "failed to satisfy constraint: Member must satisfy constraint: [Member must have "
            "length less than or equal to 50, Member must have length greater than or equal to 1, "
            "Member must satisfy regular expression pattern: ([a-z]{2,}-){2,}[0-9]]"
        )), (
            f"region {bad_region!r} was refused with {code}: {message!r}"
        )
        absent, absent_message = _refused(
            lambda n=refused_name: lw.get_web_function(functionName=n))
        assert (absent, absent_message) == (
            "ResourceNotFoundException", f"The function {arn_prefix}{refused_name} does not exist."
        ), (
            f"reading the function refused region {bad_region!r} answered {absent}: "
            f"{absent_message!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
