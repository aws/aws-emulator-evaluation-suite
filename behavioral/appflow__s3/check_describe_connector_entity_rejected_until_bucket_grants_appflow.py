"""describe-connector-entity-rejected-until-bucket-grants-appflow."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-connector-entity-rejected-until-bucket-grants-appflow"
GROUP = "s3-source"
SERVICES = ["appflow", "s3"]

_DENIED = (
    "ConnectorServerException",
    "Error while communicating to connector: Failed to retrieve data from s3. "
    "Status Code: 403, Error Code: AccessDenied",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeConnectorEntity on an S3 prefix is refused with S3's AccessDenied until the bucket
    policy lets AppFlow list and read it; the same call then returns the CSV header as fields.

    Reference: https://docs.aws.amazon.com/appflow/latest/userguide/s3-policies-management.html
    """
    appflow = ctx.client("appflow")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-afsrc-")
    key = "exports/batch-001.csv"
    marker = f"col_{ctx.unique_name('m')[-8:]}"
    header = ["record_id", "quantity", marker]

    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    body = ",".join(header) + "\n" + "7,3,north\n8,5,south\n"
    s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))

    def describe():
        return appflow.describe_connector_entity(
            connectorEntityName=f"s3://{bucket}/exports", connectorType="S3"
        )

    got = _refusal(describe)
    assert got == _DENIED, f"a bucket that grants AppFlow nothing gave {got!r}, expected {_DENIED!r}"

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowAppFlowSourceRead",
            "Effect": "Allow",
            "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": ["s3:ListBucket", "s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    described = None
    for attempt in range(8):
        try:
            described = describe()
            break
        except ClientError as exc:
            # a new bucket policy can take a moment to reach the service that evaluates it
            err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if err != _DENIED or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))
    fields = described["connectorEntityFields"]
    names = [f["identifier"] for f in fields]
    assert names == header, f"fields described from the object are {names!r}, expected its header {header!r}"
    types = {f["identifier"]: f["supportedFieldTypeDetails"]["v1"]["fieldType"] for f in fields}
    assert set(types.values()) == {"string"}, f"field types read from a CSV are {types!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
