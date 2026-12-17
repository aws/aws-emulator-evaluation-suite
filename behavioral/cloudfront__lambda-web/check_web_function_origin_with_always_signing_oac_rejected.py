"""web-function-origin-with-always-signing-oac-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "web-function-origin-with-always-signing-oac-rejected"
GROUP = "origin-access-control"
SERVICES = ["cloudfront", "lambda-web"]

_SERVER_JS = (
    "const http = require('http');\n"
    "http.createServer((req, res) => {\n"
    "  res.writeHead(200, {'content-type': 'text/plain'});\n"
    "  res.end('web function behind cloudfront');\n"
    "}).listen(process.env.PORT || 8080);\n"
)
_REFUSED_CODE = "IllegalOriginAccessConfiguration"
_REFUSED_MESSAGE = (
    "Illegal configuration: Lambda-Web origins require always-amz-auth signing behavior."
)
_NO_OAC_MESSAGE = "The specified origin access control does not exist."
_IN_USE_MESSAGE = "The CloudFront origin access control is still being used."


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _wait(read, done, what: str, budget_s: float, interval_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _gone(read, not_found: str) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == not_found:
            return True
        raise
    return False


def _code_bucket(ctx, s3) -> tuple[str, str]:
    """A versioned bucket holding the server zip the web function builds from."""
    bucket = ctx.unique_name("sim2real-xsvc-lwcode-").lower()
    args = {"Bucket": bucket}
    # us-east-1 is the one Region where CreateBucket refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:GetObjectVersion"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.js", _SERVER_JS)
    version = s3.put_object(Bucket=bucket, Key="server.zip", Body=buf.getvalue())["VersionId"]
    ctx.on_cleanup(_teardown(
        lambda: s3.delete_object(Bucket=bucket, Key="server.zip", VersionId=version),
        "NoSuchKey", "NoSuchVersion",
    ))
    return bucket, "server.zip"


def _web_function_domain(ctx, iam, lw, bucket: str, key: str) -> str:
    """An IamAuth HomeRegion web function endpoint owned by this run; returns its hostname."""
    role = ctx.unique_name("sim2real-xsvc-lwrole-")
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-xsvc-lwfn-")
    request = dict(
        functionName=fn,
        revisionConfig={
            "buildConfig": {
                "codeConfig": {"s3Object": {"bucket": bucket, "key": key}},
                "runtimeConfig": {"runtime": "nodejs24.x"},
            },
            "serviceConfig": {"executionRoleArn": role_arn},
        },
        endpointConfig={"endpointName": "edge", "endpointType": "HomeRegion",
                        "authType": "IamAuth"},
        tags={"sim2real": CHECK},
    )
    for attempt in range(8):
        try:
            lw.create_web_function(**request)
            break
        except ClientError as exc:
            # A role created moments ago is not yet passable: IAM propagation.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))

    def _delete_function() -> None:
        lw.delete_web_function(functionName=fn)
        _wait(lambda: _gone(lambda: lw.get_web_function(functionName=fn),
                            "ResourceNotFoundException"),
              bool, "web function deletion", 300, 2)

    ctx.on_cleanup(_teardown(_delete_function, "ResourceNotFoundException"))
    endpoint = _wait(lambda: lw.get_web_function_endpoint(functionName=fn, endpointName="edge"),
                     lambda e: e["state"] == "Active", "web function endpoint Active", 300, 2)
    return endpoint["domainName"]


def _oac(ctx, cf, behavior: str) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-oac-{behavior}-")[:64]
    oac = cf.create_origin_access_control(OriginAccessControlConfig={
        "Name": name, "Description": "sim2real", "SigningProtocol": "sigv4",
        "SigningBehavior": behavior, "OriginAccessControlOriginType": "lambda",
    })["OriginAccessControl"]
    oac_id = oac["Id"]
    ctx.on_cleanup(_teardown(
        lambda: cf.delete_origin_access_control(Id=oac_id, IfMatch=cf.get_origin_access_control(
            Id=oac_id)["ETag"]),
        "NoSuchOriginAccessControl",
    ))
    return oac_id


def _distribution_config(ref: str, domain: str, oac_id: str) -> dict:
    """A disabled distribution with one web function origin signed through ``oac_id``."""
    return {
        "CallerReference": ref,
        "Comment": "sim2real",
        "Enabled": False,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "web-function",
            "DomainName": domain,
            "OriginAccessControlId": oac_id,
            "CustomOriginConfig": {
                "HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": "https-only",
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "web-function",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def _delete_distribution(cf, dist_id: str) -> None:
    """Delete a disabled distribution once its deployment settles, then read it gone."""
    # poll-interval: a distribution deploys for minutes; a 15 s read keeps the call count low.
    _wait(lambda: cf.get_distribution(Id=dist_id)["Distribution"]["Status"],
          lambda s: s == "Deployed", "distribution Deployed", 1500, 15)
    etag = cf.get_distribution_config(Id=dist_id)["ETag"]
    cf.delete_distribution(Id=dist_id, IfMatch=etag)
    _wait(lambda: _gone(lambda: cf.get_distribution(Id=dist_id), "NoSuchDistribution"),
          bool, "distribution deletion", 120, 2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A distribution whose Lambda Web Function origin carries an OAC signing `always` is refused;
    the same origin with an `always-amz-auth` OAC is accepted and keeps that OAC attached.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/private-content-restricting-access-to-lambda-web.html
    """
    cf = ctx.client("cloudfront")
    domain = _web_function_domain(ctx, ctx.client("iam"), ctx.client("lambda-web"),
                                  *_code_bucket(ctx, ctx.client("s3")))
    plain_oac = _oac(ctx, cf, "always")
    amz_oac = _oac(ctx, cf, "always-amz-auth")

    refused_ref = ctx.unique_name("sim2real-xsvc-ref-")
    try:
        leaked = cf.create_distribution(
            DistributionConfig=_distribution_config(refused_ref, domain, plain_oac)
        )["Distribution"]["Id"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: _delete_distribution(cf, leaked), "NoSuchDistribution"))
        raise AssertionError("a web function origin with an `always` OAC was accepted")
    assert got == (_REFUSED_CODE, _REFUSED_MESSAGE), (
        f"a web function origin with an `always` OAC: expected {_REFUSED_CODE}, got {got!r}"
    )

    made = cf.create_distribution(
        DistributionConfig=_distribution_config(ctx.unique_name("sim2real-xsvc-ref-"), domain,
                                                amz_oac)
    )["Distribution"]
    dist_id = made["Id"]
    ctx.on_cleanup(_teardown(lambda: _delete_distribution(cf, dist_id), "NoSuchDistribution"))

    stored = cf.get_distribution_config(Id=dist_id)["DistributionConfig"]["Origins"]["Items"][0]
    assert (stored["DomainName"], stored["OriginAccessControlId"]) == (domain, amz_oac), (
        f"the accepted distribution's origin reads {stored['DomainName']!r} with OAC "
        f"{stored['OriginAccessControlId']!r}, expected the web function's host and the "
        f"always-amz-auth OAC"
    )

    # The refused request attached nothing: the `always` OAC has no distribution and deletes.
    etag = cf.get_origin_access_control(Id=plain_oac)["ETag"]
    cf.delete_origin_access_control(Id=plain_oac, IfMatch=etag)
    absent = _refusal(lambda: cf.get_origin_access_control(Id=plain_oac))
    assert absent == ("NoSuchOriginAccessControl", _NO_OAC_MESSAGE), (
        f"the deleted `always` OAC still answers: {absent!r}"
    )
    in_use = _refusal(lambda: cf.delete_origin_access_control(
        Id=amz_oac, IfMatch=cf.get_origin_access_control(Id=amz_oac)["ETag"]
    ))
    assert in_use == ("OriginAccessControlInUse", _IN_USE_MESSAGE), (
        f"deleting the OAC the accepted distribution uses answered {in_use!r}, "
        f"expected OriginAccessControlInUse"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
