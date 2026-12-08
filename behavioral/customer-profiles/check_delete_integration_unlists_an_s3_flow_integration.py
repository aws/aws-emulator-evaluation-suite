"""delete-integration-unlists-an-s3-flow-integration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-integration-unlists-an-s3-flow-integration"
GROUP = "integrations"
SERVICES = ["customer-profiles"]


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
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed_uris(cp, domain: str) -> set[str]:
    uris, token = set(), None
    while True:
        kw = {"DomainName": domain, "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        page = cp.list_integrations(**kw)
        uris.update(i["Uri"] for i in page["Items"])
        token = page.get("NextToken")
        if not token:
            return uris


def _delete_bucket(s3, bucket: str) -> None:
    for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_flow(appflow, name: str) -> None:
    """Delete the flow and wait until it reads not found, before its key may go."""
    appflow.delete_flow(flowName=name, forceDelete=True)
    deadline = time.monotonic() + 60
    while True:
        try:
            appflow.describe_flow(flowName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"flow {name} still readable 60s after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a domain's S3 flow integration removes it from GetIntegration and ListIntegrations,
    and a second delete of the same URI is refused as not found.
    """
    cp = ctx.client("customer-profiles")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    appflow = ctx.client("appflow")

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Effect": "Allow",
             "Principal": {"Service": ["profile.amazonaws.com", "appflow.amazonaws.com"]},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:CreateGrant", "kms:DescribeKey"],
             "Resource": "*"},
        ],
    }
    key_arn = kms.create_key(
        Description="sim2real flow encryption key",
        Policy=json.dumps(key_policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))

    assert key_arn.startswith(f"arn:aws:kms:{ctx.region}:{ctx.account}:key/"), "CreateKey Arn is not a key ARN"

    bucket = ctx.unique_name("sim2real-behav-cpflow-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": ["s3:ListBucket", "s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    s3.put_object(Bucket=bucket, Key="ledger/entries.csv", Body=b"entryNo,tier\nE-1,silver\n")

    domain = ctx.unique_name("sim2real-behav-cpint-")
    cp.create_domain(DomainName=domain, DefaultExpirationDays=7, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException"))

    otype = "LedgerEntry"
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="ledger entries read from a bucket",
        Fields={
            "entryNo": {"Source": "_source.entryNo", "Target": "_profile.AccountNumber", "ContentType": "STRING"},
            "tier": {"Source": "_source.tier", "Target": "_profile.Attributes.tier", "ContentType": "STRING"},
        },
        Keys={"_account": [{"StandardIdentifiers": ["PROFILE", "UNIQUE"], "FieldNames": ["entryNo"]}]},
        Tags={"sim2real": CHECK},
    )

    flow = ctx.unique_name("sim2real-behav-cpflow-")
    ctx.on_cleanup(_teardown(lambda: _delete_flow(appflow, flow), "ResourceNotFoundException"))
    put = cp.put_integration(
        DomainName=domain,
        ObjectTypeName=otype,
        Tags={"sim2real": CHECK},
        FlowDefinition={
            "FlowName": flow,
            "Description": "on demand ledger import",
            "KmsArn": key_arn,
            "SourceFlowConfig": {
                "ConnectorType": "S3",
                "SourceConnectorProperties": {"S3": {"BucketName": bucket, "BucketPrefix": "ledger"}},
            },
            "Tasks": [
                {"TaskType": "Filter", "SourceFields": ["entryNo", "tier"], "ConnectorOperator": {"S3": "PROJECTION"}},
                {"TaskType": "Map", "SourceFields": ["entryNo"], "DestinationField": "entryNo",
                 "ConnectorOperator": {"S3": "NO_OP"}},
                {"TaskType": "Map", "SourceFields": ["tier"], "DestinationField": "tier",
                 "ConnectorOperator": {"S3": "NO_OP"}},
            ],
            "TriggerConfig": {"TriggerType": "OnDemand"},
        },
    )
    uri = put["Uri"]
    ctx.on_cleanup(_teardown(lambda: cp.delete_integration(DomainName=domain, Uri=uri),
                             "ResourceNotFoundException"))
    assert uri == f"arn:aws:appflow:{ctx.region}:{ctx.account}:flow/{flow}", f"PutIntegration Uri was {uri!r}"
    assert put["DomainName"] == domain, f"PutIntegration DomainName was {put.get('DomainName')!r}"
    assert put["ObjectTypeName"] == otype, f"PutIntegration ObjectTypeName was {put.get('ObjectTypeName')!r}"

    got = cp.get_integration(DomainName=domain, Uri=uri)
    assert (got["Uri"], got["ObjectTypeName"]) == (uri, otype), f"GetIntegration read back {got!r}"
    assert uri in _listed_uris(cp, domain), "ListIntegrations does not list the new integration"

    deleted = cp.delete_integration(DomainName=domain, Uri=uri)
    assert deleted["Message"] == "Deleted", f"DeleteIntegration Message was {deleted.get('Message')!r}"

    assert _refusal(lambda: cp.get_integration(DomainName=domain, Uri=uri)) == (
        "ResourceNotFoundException",
        f"Integration URI ({uri}) not found for DomainName ({domain})",
    ), "GetIntegration of the deleted integration was not refused as not found"
    assert uri not in _listed_uris(cp, domain), "ListIntegrations still lists the deleted integration"
    assert _refusal(lambda: cp.delete_integration(DomainName=domain, Uri=uri)) == (
        "ResourceNotFoundException", "Integration not found",
    ), "a second DeleteIntegration of the same URI was not refused as not found"

    def _flow_gone() -> bool:
        try:
            appflow.describe_flow(flowName=flow)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    # The flow the integration created on the domain's behalf goes with it.
    deadline = time.monotonic() + max(30.0, min(120.0, ctx.time_left() - 90.0))
    while not _flow_gone():
        if time.monotonic() > deadline:
            raise AssertionError(f"the flow behind the deleted integration still describes: {flow}")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
