"""get-function-code-location-serves-the-exact-uploaded-zip."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import ssl
import time
import urllib.request
import zipfile

from behavioral_harness import tags

CHECK = "get-function-code-location-serves-the-exact-uploaded-zip"
GROUP = "environment-fidelity"
SERVICES = ["dynamodb", "lambda", "rekognition", "s3"]

_ROLE_ASSUMABLE_DEADLINE_S = 600

#: Shipped verbatim: the assertion is a byte comparison, so a paraphrase would make "the served
#: bytes are the uploaded bytes" a claim about a different program.
_HANDLER = """const { Rekognition } = require('@aws-sdk/client-rekognition');
const { DynamoDB } = require('@aws-sdk/client-dynamodb');
const client = new Rekognition({});

exports.handler = async (event) => {
    const key = event.Records[0].s3.object.key;
    console.log(key);

    const params = {
        Image: {
            S3Object: {
                Bucket: process.env.BUCKET_NAME,
                Name: key
            },
        },
        MaxLabels: 10,
        MinConfidence: 70
    };

    const response = await client.detectLabels(params);
    const labels = response.Labels || [];
    console.log(labels.map(i => i.Name).toString());

    const tableName = process.env.TABLE_NAME || "";
    const dynamodb = new DynamoDB({});

    const dynamodbParams = {
        TableName: tableName,
        Item: {
            image_name: {'S': key},
            labels: {'S': labels.map(i => i.Name).toString()}
        },
        ConditionExpression: 'attribute_not_exists(image_name)'
    };

    try {
        await dynamodb.putItem(dynamodbParams);
    }
    catch(err) {
        console.log(err);
    }

    return;
};
"""


@tags("axis:happy-path", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GetFunction's Code.Location serves the exact bytes that were in the S3 object the function was
    created from — Lambda's internal copy, not a repackaged one — and the reported CodeSha256 and
    CodeSize are computed from those same bytes, not echoed from the S3Bucket/S3Key request.
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")
    payload = _zipped(_HANDLER)
    bucket, key = _source_object(ctx, s3, payload)
    fn = _function(ctx, lam, bucket, key)

    got = lam.get_function(FunctionName=fn)
    assert got["Code"]["RepositoryType"] == "S3", (
        f"a Zip-packaged function reports its code repository as S3; got {got['Code']!r}"
    )
    location = got["Code"]["Location"]
    assert location.startswith("https://"), (
        f"Code.Location must be a fetchable https URL; got {location.split('?')[0]!r}"
    )

    code_url, route_headers = ctx.endpoint_route(location)
    with urllib.request.urlopen(
        urllib.request.Request(code_url, headers=route_headers),
        timeout=120,
        context=_ssl_context(ctx.http_verify),
    ) as resp:
        served = resp.read()
    assert served == payload, (
        f"the presigned URL must serve the exact object that was uploaded to s3://{bucket}/{key}; "
        f"it served {len(served)} bytes and {len(payload)} were in the S3 object"
    )

    with zipfile.ZipFile(io.BytesIO(served)) as archive:
        names = archive.namelist()
        assert names == ["index.js"], (
            f"the archive holds exactly the one entry that was zipped; got {names!r}"
        )
        source = archive.read("index.js").decode()
    assert source == _HANDLER, (
        f"the served index.js must be byte-identical to the uploaded source; it differs at offset "
        f"{next((i for i, (a, b) in enumerate(zip(source, _HANDLER)) if a != b), len(_HANDLER))}"
    )

    # The digest and the size are COMPUTED from the bytes Lambda served, not echoed from the request.
    expected_sha = base64.b64encode(hashlib.sha256(payload).digest()).decode()
    assert got["Configuration"]["CodeSha256"] == expected_sha, (
        f"CodeSha256 is base64(sha256(zip)); Lambda reported "
        f"{got['Configuration']['CodeSha256']!r}, the archive hashes to {expected_sha!r}"
    )
    assert got["Configuration"]["CodeSize"] == len(payload), (
        f"CodeSize is the archive's byte length ({len(payload)}); Lambda reported "
        f"{got['Configuration']['CodeSize']!r}"
    )

    # These are derived from what was SERVED, never from the fixed _HANDLER constant.
    assert "MaxLabels: 10" in source, (
        f"the served handler must still declare MaxLabels 10; the DetectLabels params block read "
        f"{source[source.find('const params'):source.find('};', source.find('const params'))]!r}"
    )
    assert "MinConfidence: 70" in source, (
        "the served handler must still declare MinConfidence 70"
    )
    assert "attribute_not_exists(image_name)" in source, (
        "the served handler must still carry the conditional putItem that is the defect under test"
    )


# ===== helpers =====
def _zipped(src: str) -> bytes:
    """A deterministic single-entry zip: a fixed timestamp, so the digest is a function of the source
    alone and the CodeSha256 assertion above is reproducible."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        info = zipfile.ZipInfo("index.js", date_time=(2026, 1, 1, 0, 0, 0))
        info.external_attr = 0o644 << 16
        z.writestr(info, src)
    return buf.getvalue()


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only an error code in ``not_found`` means the resource is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _source_object(ctx, s3, payload: bytes) -> tuple[str, str]:
    """This check's own bucket holding the deployment package, independent of Lambda's own copy of it."""
    bucket = ctx.unique_name("sim2real-scn-rekcode-")
    # us-east-1 is the one region where CreateBucket rejects an explicit LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": "reference-architectures"}]}
    )

    def _empty_and_delete() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    key = "index.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=payload)
    return bucket, key


def _function(ctx, lam, bucket: str, key: str) -> str:
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-scn-rekrole-")
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "reference-architectures"}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    arn = iam.get_role(RoleName=role)["Role"]["Arn"]

    fn = ctx.unique_name("sim2real-scn-rekfn-")
    deadline = time.monotonic() + _ROLE_ASSUMABLE_DEADLINE_S
    last = None
    while time.monotonic() < deadline:
        try:
            lam.create_function(FunctionName=fn, Runtime="nodejs22.x", Role=arn,
                                Handler="index.handler", Code={"S3Bucket": bucket, "S3Key": key},
                                Timeout=60, Tags={"sim2real": "reference-architectures"})
            break
        except ClientError as exc:
            last = exc.response["Error"]["Code"]
            if last != "InvalidParameterValueException":
                raise
            time.sleep(5)
    else:
        raise AssertionError(
            f"Lambda never accepted the freshly created role within "
            f"{_ROLE_ASSUMABLE_DEADLINE_S}s; last error code was {last!r}"
        )
    ctx.on_cleanup(lambda: _drop_function(ctx, fn))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn


def _drop_function(ctx, fn: str) -> None:
    _teardown(lambda: ctx.client("lambda").delete_function(FunctionName=fn), "ResourceNotFoundException")()
    _teardown(
        lambda: ctx.client("logs").delete_log_group(logGroupName=f"/aws/lambda/{fn}"),
        "ResourceNotFoundException",
    )()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
