"""bucket-default-naming-a-key-replica-in-another-region-rejects-signed-and-presigned-writes."""
from __future__ import annotations

import re
import time
from xml.etree import ElementTree

import requests
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-default-naming-a-key-replica-in-another-region-rejects-signed-and-presigned-writes"
GROUP = "encryption"
SERVICES = ["kms", "s3"]

_MRK_ARN = re.compile(r"^arn:aws[a-z-]*:kms:([a-z0-9-]+):(\d{12}):key/(mrk-[0-9a-f]{32})$")


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key's deletion after the shortest waiting period; absence is fine."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object and the bucket, then read it gone before any key it names is retired."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    try:
        s3.head_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["ResponseMetadata"]["HTTPStatusCode"] == 404:
            return
        raise
    raise AssertionError("the bucket still answers HeadBucket after its delete")


def _refusal(fn):
    """(code, message, status) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call succeeded where a refusal was expected: {result!r}")


def _wait_enabled(kms, key_id: str, budget_s: float) -> None:
    """Poll DescribeKey until the key reads Enabled."""
    deadline = time.monotonic() + budget_s
    while True:
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state == "Enabled":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the replica key is still {state!r} after {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A bucket whose SSE-KMS default names a key replica in another Region accepts the setting,
    then refuses header-less signed and presigned PutObject with KMS.NotFoundException and stores
    nothing; with the default naming the bucket's own Region's key the same write is encrypted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html
    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html
    """
    # Any Region other than the bucket's shows the refusal, so the replica goes to us-east-1 (or
    # us-west-2 when the bucket is in us-east-1): both are enabled in every account by default.
    foreign = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    kms = ctx.client("kms")
    kms_foreign = ctx.client("kms", region=foreign)
    s3 = ctx.client("s3")
    # SSE-KMS requests are accepted only under SigV4, so the presigned URLs are SigV4 ones, on the
    # bucket's Regional endpoint so no redirect changes the signed host.
    presigner = ctx.client("s3", endpoint_url=ctx.service_url(f"https://s3.{ctx.region}.amazonaws.com"),
                           config=Config(signature_version="s3v4"))

    primary = kms.create_key(
        Description=ctx.unique_name("sim2real-mrk-default-"), MultiRegion=True,
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=primary["KeyId"]: _retire_key(kms, kid))
    home = _MRK_ARN.match(primary["Arn"])
    assert home and home.group(1) == ctx.region and home.group(2) == ctx.account, (
        f"the primary key ARN has an unexpected shape (Region {home and home.group(1)!r})"
    )

    replica = kms.replicate_key(
        KeyId=primary["KeyId"], ReplicaRegion=foreign,
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["ReplicaKeyMetadata"]
    ctx.on_cleanup(lambda kid=replica["KeyId"]: _retire_key(kms_foreign, kid))
    away = _MRK_ARN.match(replica["Arn"])
    assert away and away.group(1) == foreign and away.group(3) == home.group(3), (
        f"the replica ARN must name {foreign!r} and the primary's key id; Region was "
        f"{away and away.group(1)!r}"
    )
    _wait_enabled(kms_foreign, replica["KeyId"], max(30.0, min(240.0, (ctx.time_left() or 300) / 3)))

    bucket = ctx.unique_name("sim2real-mrk-default-")
    params = {"Bucket": bucket}
    # us-east-1 is CreateBucket's implicit Region and takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    def _default(key_arn):
        return {"Rules": [{"ApplyServerSideEncryptionByDefault": {
            "SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key_arn}, "BucketKeyEnabled": False}]}

    accepted = s3.put_bucket_encryption(
        Bucket=bucket, ServerSideEncryptionConfiguration=_default(replica["Arn"]))
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"PutBucketEncryption naming the foreign replica answered "
        f"{accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    rule = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"][0]
    named = rule["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID")
    echoed = _MRK_ARN.match(named or "")
    assert named == replica["Arn"], (
        f"GetBucketEncryption must echo the replica's ARN as stored; it names Region "
        f"{echoed and echoed.group(1)!r} (expected {foreign!r}), same key id="
        f"{bool(echoed) and echoed.group(3) == away.group(3)}"
    )

    payload = b"default-encrypted write"
    expected = ("KMS.NotFoundException", f"Invalid arn {foreign}", 400)
    signed = _refusal(lambda: s3.put_object(Bucket=bucket, Key="signed.bin", Body=payload))
    assert signed == expected, f"the signed PutObject was refused {signed!r}, expected {expected!r}"

    url = presigner.generate_presigned_url("put_object", Params={"Bucket": bucket, "Key": "presigned.bin"},
                                    ExpiresIn=300)
    answer = requests.put(url, data=payload, verify=ctx.http_verify, timeout=60,
                          allow_redirects=False)
    assert answer.status_code == 400, (
        f"the presigned PutObject answered {answer.status_code}: {answer.content[:300]!r}"
    )
    root = ElementTree.fromstring(answer.content)
    fields = (root.tag, root.findtext("Code"), root.findtext("Message"))
    assert fields == ("Error", expected[0], expected[1]), (
        f"the presigned PutObject was refused {fields!r}, expected Error/{expected[0]}/{expected[1]}"
    )

    for key in ("signed.bin", "presigned.bin"):
        missing = _refusal(lambda k=key: s3.head_object(Bucket=bucket, Key=k))
        assert missing[2] == 404, f"HeadObject of the refused {key!r} answered {missing!r}, not 404"
    listed = s3.list_objects_v2(Bucket=bucket)
    assert listed["KeyCount"] == 0, f"the bucket lists {listed['KeyCount']} object(s) after refusals"

    s3.put_bucket_encryption(Bucket=bucket, ServerSideEncryptionConfiguration=_default(primary["Arn"]))
    stored = s3.put_object(Bucket=bucket, Key="signed.bin", Body=payload)
    assert stored["ResponseMetadata"]["HTTPStatusCode"] == 200, (
        f"the control PutObject answered {stored['ResponseMetadata']['HTTPStatusCode']!r}, expected 200"
    )
    head = s3.head_object(Bucket=bucket, Key="signed.bin")
    assert (head["ServerSideEncryption"], head.get("SSEKMSKeyId")) == ("aws:kms", primary["Arn"]), (
        f"the control object is encrypted {head['ServerSideEncryption']!r}, under the primary key: "
        f"{head.get('SSEKMSKeyId') == primary['Arn']}"
    )
    url = presigner.generate_presigned_url("put_object", Params={"Bucket": bucket, "Key": "presigned.bin"},
                                    ExpiresIn=300)
    answer = requests.put(url, data=payload, verify=ctx.http_verify, timeout=60,
                          allow_redirects=False)
    assert answer.status_code == 200, f"the control presigned PutObject answered {answer.status_code}"
    got = s3.get_object(Bucket=bucket, Key="presigned.bin")
    assert got["Body"].read() == payload and got.get("SSEKMSKeyId") == primary["Arn"], (
        "the presigned control object does not read back as the payload under the primary key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
