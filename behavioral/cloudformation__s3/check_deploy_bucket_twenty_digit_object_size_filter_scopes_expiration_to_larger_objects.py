"""deploy-bucket-twenty-digit-object-size-filter-scopes-expiration-to-larger-objects."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-twenty-digit-object-size-filter-scopes-expiration-to-larger-objects"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

# Twenty characters, the most the template property admits; numerically 4096 bytes.
_THRESHOLD_TEXT = "00000000000000004096"
_THRESHOLD = 4096
_DAYS = 3650
_HEADER = re.compile(r'^expiry-date="(?P<date>[^"]+)", rule-id="(?P<rule>[^"]+)"$')


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and block until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _clear_bucket(s3, bucket: str) -> None:
    """Remove every object version so the stack can delete the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            gone = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if gone:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": gone, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _expiration_of(s3, bucket: str, key: str, *, attempts: int = 10) -> tuple[str, dict]:
    """The object's Expiration header once the new lifecycle rule has propagated to it."""
    delay = 2.0
    for _ in range(attempts):
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration"):
            return head["Expiration"], head
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"{key!r} never carried an Expiration header; last head was {head!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A twenty-character ObjectSizeGreaterThan in a bucket template reaches S3 as its number,
    and the expiration rule it scopes is reported on an object one byte over it, not one at it.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-szstk-")
    bucket = ctx.unique_name("sim2real-xsvc-szbkt-")
    assert len(_THRESHOLD_TEXT) == 20 and int(_THRESHOLD_TEXT) == _THRESHOLD

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Sized": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "LifecycleConfiguration": {"Rules": [{
                    "Id": "only-large-objects",
                    "Status": "Enabled",
                    "ObjectSizeGreaterThan": _THRESHOLD_TEXT,
                    "ExpirationInDays": _DAYS,
                }]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
        },
    }
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )
    ctx.on_cleanup(lambda name=bucket: _clear_bucket(s3, name))

    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert len(rules) == 1, f"S3 holds {len(rules)} lifecycle rules: {rules!r}"
    assert rules[0]["ID"] == "only-large-objects", f"rule id was {rules[0]['ID']!r}"
    # The template rule carries no prefix, so S3 stores the size bound beside an empty one.
    assert rules[0]["Filter"] == {"And": {"Prefix": "", "ObjectSizeGreaterThan": _THRESHOLD}}, (
        f"S3 rule filter was {rules[0]['Filter']!r}, expected an And of an empty prefix and "
        f"ObjectSizeGreaterThan {_THRESHOLD}"
    )
    assert rules[0]["Expiration"] == {"Days": _DAYS}, f"expiration was {rules[0]['Expiration']!r}"

    s3.put_object(Bucket=bucket, Key="large.bin", Body=b"L" * (_THRESHOLD + 1))
    s3.put_object(Bucket=bucket, Key="exact.bin", Body=b"E" * _THRESHOLD)

    header, head = _expiration_of(s3, bucket, "large.bin")
    parsed = _HEADER.match(header)
    assert parsed, f"Expiration header of the larger object had an unexpected form: {header!r}"
    assert parsed["rule"] == "only-large-objects", f"rule-id was {parsed['rule']!r}"
    # S3 adds the rule's days to the creation time and rounds up to the next midnight UTC.
    created = head["LastModified"].astimezone(dt.timezone.utc)
    due = (created + dt.timedelta(days=_DAYS)).date() + dt.timedelta(days=1)
    want = dt.datetime(due.year, due.month, due.day, tzinfo=dt.timezone.utc)
    got = dt.datetime.strptime(parsed["date"], "%a, %d %b %Y %H:%M:%S GMT").replace(
        tzinfo=dt.timezone.utc)
    assert got == want, f"expiry-date was {got.isoformat()}, expected {want.isoformat()}"

    exact = s3.head_object(Bucket=bucket, Key="exact.bin")
    assert exact["ContentLength"] == _THRESHOLD, f"length was {exact['ContentLength']!r}"
    assert "Expiration" not in exact, (
        f"an object of exactly {_THRESHOLD} bytes is not larger than the filter, yet carried "
        f"{exact['Expiration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
