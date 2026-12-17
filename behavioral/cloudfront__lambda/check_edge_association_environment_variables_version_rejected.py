"""edge-association-environment-variables-version-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "edge-association-environment-variables-version-rejected"
GROUP = "lambda-edge-association"
SERVICES = ["cloudfront", "lambda"]

# Lambda@Edge accepts only functions in US East (N. Virginia); the Region is the contract.
EDGE_REGION = "us-east-1"

# AWS managed cache policy "CachingDisabled" (a public, account-independent id).
CACHING_DISABLED_POLICY = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"

_TRUST_BOTH = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": ["lambda.amazonaws.com", "edgelambda.amazonaws.com"]},
        "Action": "sts:AssumeRole",
    }],
}

_HANDLER = "def handler(event, context):\n    return event['Records'][0]['cf']['request']\n"

_TAG_VALUE = "edge-association-environment-variables-version-rejected"


def _budget(ctx, cap_s: float) -> float:
    """A wait bound that fits the time the runner still allows, with a floor."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(30.0, min(cap_s, left - 20.0))


def _wait(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)


def _refusal(call):
    """(HTTP status, code, message) of the refusal ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused, but it was accepted: {answer!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.py", source)
    return buf.getvalue()


def _drop_distribution(ctx, cf, dist_id: str) -> None:
    """Disable if needed, wait until Deployed, delete, and read it back as gone."""
    try:
        got = cf.get_distribution_config(Id=dist_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchDistribution":
            return
        raise
    config, etag = got["DistributionConfig"], got["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        etag = cf.update_distribution(Id=dist_id, IfMatch=etag, DistributionConfig=config)["ETag"]

    def status():
        answer = cf.get_distribution(Id=dist_id)
        return answer["Distribution"]["Status"], answer["ETag"]

    _, etag = _wait(status, lambda s: s[0] == "Deployed", f"distribution {dist_id} Deployed",
                    _budget(ctx, 1500.0), pause_s=2.0)
    cf.delete_distribution(Id=dist_id, IfMatch=etag)

    def gone():
        try:
            cf.get_distribution(Id=dist_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchDistribution":
                return True
            raise
        return False

    _wait(gone, bool, f"distribution {dist_id} deleted", _budget(ctx, 300.0))


def _delete_quietly_if_absent(call, *absent_codes: str):
    """A cleanup running ``call``; only the resource's own not-found codes count as gone."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return undo


def _ids_with_comment(cf, comment: str) -> list:
    """Ids of every distribution whose Comment is ``comment``, across all pages."""
    ids, marker = [], ""
    while True:
        page = cf.list_distributions(Marker=marker, MaxItems="100")["DistributionList"]
        ids += [item["Id"] for item in page.get("Items", []) if item.get("Comment") == comment]
        if not page.get("IsTruncated"):
            return ids
        marker = page["NextMarker"]


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CloudFront refuses a viewer-request association naming a published us-east-1 version that has
    environment variables (InvalidLambdaFunctionAssociation, 400) and creates no distribution, while
    the same disabled distribution without the association is accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/lambda-at-edge-function-restrictions.html
    """
    cf = ctx.client("cloudfront")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    edge = ctx.client("lambda", region=EDGE_REGION)
    account = ctx.client("sts").get_caller_identity()["Account"]
    assert re.fullmatch(r"\d{12}", account), f"caller account must be 12 digits, got {account!r}"

    # The origin is a private bucket the check owns; the distributions stay disabled.
    bucket = ctx.unique_name("sim2real-edge-env-origin-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_delete_quietly_if_absent(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _TAG_VALUE}]})

    role_name = ctx.unique_name("sim2real-edge-env-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST_BOTH),
        Description="sim2real execution role trusted by lambda and edgelambda",
        Tags=[{"Key": "sim2real", "Value": _TAG_VALUE}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_delete_quietly_if_absent(lambda: iam.delete_role(RoleName=role_name),
                                             "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{account}:role/{role_name}", f"unexpected role ARN {role_arn!r}"

    function_name = ctx.unique_name("sim2real-edge-env-fn-")
    created = None
    for attempt in range(10):
        try:
            created = edge.create_function(
                FunctionName=function_name,
                Runtime="python3.12",
                Architectures=["x86_64"],
                Environment={"Variables": {"GREETING": "hello"}},
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": _zip(_HANDLER)},
                Timeout=5,
                MemorySize=128,
                Tags={"sim2real": _TAG_VALUE},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 10.0))
    ctx.on_cleanup(_delete_quietly_if_absent(
        lambda: edge.delete_function(FunctionName=function_name), "ResourceNotFoundException"))
    function_arn = created["FunctionArn"]
    assert function_arn == f"arn:aws:lambda:{EDGE_REGION}:{account}:function:{function_name}", (
        f"CreateFunction returned an unexpected ARN {function_arn!r}"
    )
    assert created["Environment"]["Variables"] == {"GREETING": "hello"}, (
        f"the function must keep its environment variables, got {created.get('Environment')!r}"
    )

    _wait(lambda: edge.get_function_configuration(FunctionName=function_name)["State"],
          lambda s: s == "Active", f"function {function_name} Active", _budget(ctx, 180.0))
    published = edge.publish_version(FunctionName=function_name)
    version_arn = published["FunctionArn"]
    assert re.fullmatch(re.escape(function_arn) + r":[1-9]\d*", version_arn), (
        f"PublishVersion must return a numbered version ARN of the function, got {version_arn!r}"
    )

    comment = ctx.unique_name("sim2real edge environment ")

    def config(associations: list) -> dict:
        return {
            "CallerReference": ctx.unique_name("sim2real-edge-env-ref-"),
            "Comment": comment,
            "Enabled": False,
            "Origins": {"Quantity": 1, "Items": [{
                "Id": "own-bucket",
                "DomainName": f"{bucket}.s3.{ctx.region}.amazonaws.com",
                "S3OriginConfig": {"OriginAccessIdentity": ""},
            }]},
            "DefaultCacheBehavior": {
                "TargetOriginId": "own-bucket",
                "ViewerProtocolPolicy": "redirect-to-https",
                "CachePolicyId": CACHING_DISABLED_POLICY,
                "LambdaFunctionAssociations": {"Quantity": len(associations), "Items": associations},
            },
        }

    def create(associations: list) -> dict:
        made = cf.create_distribution(DistributionConfig=config(associations))["Distribution"]
        ctx.on_cleanup(lambda dist_id=made["Id"]: _drop_distribution(ctx, cf, dist_id))
        return made

    association = [{"LambdaFunctionARN": version_arn, "EventType": "viewer-request",
                    "IncludeBody": False}]
    refused = _refusal(lambda: create(association))
    assert refused[:2] == (400, "InvalidLambdaFunctionAssociation"), (
        f"a version with environment variables on viewer-request must be refused with 400 "
        f"InvalidLambdaFunctionAssociation, got {refused!r}"
    )
    # The message echoes the version ARN: its static text is exact, the ARN graded by shape and
    # by the version number PublishVersion returned.
    prefix = "The function cannot have environment variables. Function: "
    message = refused[2] or ""
    assert message.startswith(prefix) and message.endswith(f":{published['Version']}") and re.fullmatch(
        r"arn:aws:lambda:us-east-1:\d{12}:function:[A-Za-z0-9_-]+:[1-9]\d*", message[len(prefix):]
    ), f"the refusal message must read {prefix!r} and then the version ARN, got {message!r}"
    assert _ids_with_comment(cf, comment) == [], "a refused CreateDistribution left a distribution"

    # The accepted control omits the association: an accepted Lambda@Edge association replicates the
    # function, which then cannot be deleted within the check. The property-specific message above is
    # what ties the refusal to the one attribute that differs from a valid association.
    accepted = create([])
    assert re.fullmatch(r"E[A-Z0-9]{8,}", accepted["Id"]), f"unexpected distribution id {accepted['Id']!r}"
    stored = cf.get_distribution_config(Id=accepted["Id"])["DistributionConfig"]
    seen = (stored["Comment"], stored["Enabled"],
            stored["DefaultCacheBehavior"]["LambdaFunctionAssociations"]["Quantity"])
    assert seen == (comment, False, 0), f"the accepted distribution reads back as {seen!r}"
    listed = _wait(lambda: _ids_with_comment(cf, comment), lambda ids: ids != [],
                   "the control distribution in ListDistributions", _budget(ctx, 120.0))
    assert listed == [accepted["Id"]], (
        f"only the control distribution may carry the run's comment; listed {len(listed)} id(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
