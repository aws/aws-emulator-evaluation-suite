"""get-bucket-request-payment-on-directory-bucket-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-bucket-request-payment-on-directory-bucket-rejected"
GROUP = "directory-bucket-unsupported-features"
SERVICES = ["s3"]

# Where S3 Express One Zone directory buckets can be created, by Region and AZ ID
# (S3 user guide, Availability Zones and Regions table).
_ZONE_IDS = {
    "us-east-1": ("use1-az4", "use1-az5", "use1-az6"),
    "us-east-2": ("use2-az1", "use2-az2"),
    "us-west-1": ("usw1-az1",),
    "us-west-2": ("usw2-az1", "usw2-az3", "usw2-az4"),
    "eu-west-1": ("euw1-az1", "euw1-az3"),
    "eu-central-1": ("euc1-az1", "euc1-az2"),
    "ap-northeast-1": ("apne1-az1", "apne1-az4"),
    "ap-northeast-2": ("apne2-az3",),
    "ap-southeast-1": ("apse1-az1",),
    "ap-southeast-2": ("apse2-az1",),
}

_KEY = "still-served.txt"
_BODY = b"directory bucket keeps serving objects\n"


def _remove(s3, ctl, bucket):
    def go():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents") or []:
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            ctl.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return go


def _directory(ctx, s3, ctl):
    zones = _ZONE_IDS.get(ctx.region)
    assert zones, f"no S3 Express One Zone AZ IDs recorded for region {ctx.region!r}"
    base = ctx.unique_name("sim2real-dbpay")
    errors = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            ctl.create_bucket(Bucket=name, CreateBucketConfiguration={
                "Location": {"Type": "AvailabilityZone", "Name": zone},
                "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
            })
        except ClientError as exc:
            errors.append((zone, exc.response["Error"]["Code"]))
            continue
        ctx.on_cleanup(_remove(s3, ctl, name))
        return name
    raise AssertionError(f"could not create a directory bucket in {zones!r}: {errors!r}")


def _general(ctx, s3):
    name = ctx.unique_name("sim2real-gppay")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_remove(s3, s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; an answer instead of a refusal raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call answered {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Requester Pays is a general-purpose bucket feature: a directory bucket refuses both reading
    and setting its request-payment configuration, while a general-purpose twin reads and sets it.
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))

    twin = _general(ctx, s3)
    payer = s3.get_bucket_request_payment(Bucket=twin).get("Payer")
    assert payer == "BucketOwner", f"a new general-purpose bucket's Payer was {payer!r}"
    s3.put_bucket_request_payment(Bucket=twin, RequestPaymentConfiguration={"Payer": "Requester"})
    payer = s3.get_bucket_request_payment(Bucket=twin).get("Payer")
    assert payer == "Requester", f"the twin's Payer after setting Requester was {payer!r}"

    directory = _directory(ctx, s3, ctl)
    code, message = _refusal(lambda: s3.get_bucket_request_payment(Bucket=directory))
    assert (code, message) == (
        "MethodNotAllowed", "The specified method is not allowed against this resource."
    ), f"GetBucketRequestPayment on a directory bucket raised {(code, message)!r}"
    code, message = _refusal(lambda: s3.put_bucket_request_payment(
        Bucket=directory, RequestPaymentConfiguration={"Payer": "Requester"}))
    assert (code, message) == (
        "NotImplemented", "The information you provided implies functionality that is not implemented."
    ), f"PutBucketRequestPayment on a directory bucket raised {(code, message)!r}"

    s3.put_object(Bucket=directory, Key=_KEY, Body=_BODY)
    body = s3.get_object(Bucket=directory, Key=_KEY)["Body"].read()
    assert body == _BODY, f"the directory bucket served {body!r} after the refusals, want {_BODY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
