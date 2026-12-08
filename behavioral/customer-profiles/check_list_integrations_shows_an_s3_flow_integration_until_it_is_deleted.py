"""list-integrations-shows-an-s3-flow-integration-until-it-is-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-integrations-shows-an-s3-flow-integration-until-it-is-deleted"
GROUP = "integrations"
SERVICES = ["customer-profiles"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _outcome(fn) -> tuple:
    """``("ok", response)`` when ``fn`` succeeds, else the ``(code, message)`` it was refused with."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _delete_flow(appflow, name: str, budget_s: float) -> None:
    """Delete the flow if it still exists and poll until DescribeFlow no longer finds it."""
    try:
        appflow.delete_flow(flowName=name, forceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            appflow.describe_flow(flowName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"flow still described {budget_s}s after its delete")
        time.sleep(2)


def _key_policy(partition: str, account: str) -> str:
    """The account administers the key; the flow and profile services may use it for this account."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "ServicesUseKey", "Effect": "Allow",
             "Principal": {"Service": ["appflow.amazonaws.com", "profile.amazonaws.com"]},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey", "kms:CreateGrant"],
             "Resource": "*"},
        ],
    })


def _domain_integrations(cp, domain: str) -> list:
    items, token = [], None
    for _ in range(20):
        kwargs = {"DomainName": domain}
        if token:
            kwargs["NextToken"] = token
        page = cp.list_integrations(**kwargs)
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items
    raise AssertionError("ListIntegrations kept returning a NextToken after 20 pages")


def _poll(read, done, ctx, what: str):
    """``read()`` until ``done`` holds for it, within a budget drawn from the check's time left."""
    deadline = time.monotonic() + max(15.0, min(60.0, ctx.time_left() - 120))
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An integration added from an S3-sourced flow is listed by ListIntegrations with its URI,
    domain and object type; once DeleteIntegration removes it, it is no longer listed, and
    GetIntegration and a second DeleteIntegration find no integration for its URI.
    """
    cp = ctx.client("customer-profiles")
    s3 = ctx.client("s3")
    kms = ctx.client("kms")
    appflow = ctx.client("appflow")
    domain = ctx.unique_name("sim2real-int-dom-")
    otype = ctx.unique_name("sim2real_int_obj_").replace("-", "_")
    bucket = ctx.unique_name("sim2real-int-src-").lower()
    flow = ctx.unique_name("sim2real-int-flow-")

    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":", 2)[1]
    key_arn = kms.create_key(
        Description="sim2real integration flow key",
        Policy=_key_policy(partition, ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    assert re.fullmatch(rf"arn:{partition}:kms:{ctx.region}:{ctx.account}:key/[0-9a-f-]{{36}}", key_arn), (
        f"CreateKey returned an ARN of unexpected shape ({len(key_arn)} chars)"
    )

    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "FlowReadsSource",
            "Effect": "Allow",
            "Principal": {"Service": "appflow.amazonaws.com"},
            "Action": ["s3:ListBucket", "s3:GetObject"],
            "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))
    s3.put_object(Bucket=bucket, Key="contacts/batch.csv",
                  Body=b"RecordId,GivenName\nr-001,Jane\nr-002,Mary\n")

    cp.create_domain(DomainName=domain, DefaultExpirationDays=1, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: cp.delete_domain(DomainName=domain), "ResourceNotFoundException")
    )
    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=otype,
        Description="synthetic contact rows",
        Fields={
            "RecordId": {"Source": "_source.RecordId", "Target": "_profile.AccountNumber",
                         "ContentType": "STRING"},
            "GivenName": {"Source": "_source.GivenName", "Target": "_profile.FirstName",
                          "ContentType": "STRING"},
        },
        Keys={"RecordId": [{"StandardIdentifiers": ["PROFILE", "UNIQUE"],
                            "FieldNames": ["RecordId"]}]},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: cp.delete_profile_object_type(DomainName=domain, ObjectTypeName=otype),
        "ResourceNotFoundException",
    ))

    # The integration creates the flow; it is never started, so nothing runs in the background.
    ctx.on_cleanup(lambda: _delete_flow(appflow, flow, 120.0))
    put = cp.put_integration(
        DomainName=domain,
        ObjectTypeName=otype,
        FlowDefinition={
            "FlowName": flow,
            "Description": "synthetic contact rows from S3",
            "KmsArn": key_arn,
            "SourceFlowConfig": {
                "ConnectorType": "S3",
                "SourceConnectorProperties": {"S3": {"BucketName": bucket, "BucketPrefix": "contacts"}},
            },
            "Tasks": [
                {"SourceFields": ["RecordId", "GivenName"], "ConnectorOperator": {"S3": "PROJECTION"},
                 "TaskType": "Filter"},
                {"SourceFields": ["RecordId"], "DestinationField": "RecordId",
                 "ConnectorOperator": {"S3": "NO_OP"}, "TaskType": "Map", "TaskProperties": {}},
                {"SourceFields": ["GivenName"], "DestinationField": "GivenName",
                 "ConnectorOperator": {"S3": "NO_OP"}, "TaskType": "Map", "TaskProperties": {}},
            ],
            "TriggerConfig": {"TriggerType": "OnDemand"},
        },
        Tags={"sim2real": CHECK},
    )
    uri = put["Uri"]
    ctx.on_cleanup(_teardown(
        lambda u=uri: cp.delete_integration(DomainName=domain, Uri=u), "ResourceNotFoundException"
    ))
    assert uri == f"arn:{partition}:appflow:{ctx.region}:{ctx.account}:flow/{flow}", (
        f"PutIntegration returned a URI of unexpected shape ({len(uri)} chars)"
    )
    assert (put["DomainName"], put["ObjectTypeName"]) == (domain, otype), (
        f"PutIntegration echoed domain match {put['DomainName'] == domain}, "
        f"object type {put.get('ObjectTypeName')!r}"
    )

    listed = _poll(lambda: [i for i in _domain_integrations(cp, domain) if i["Uri"] == uri],
                   bool, ctx, "ListIntegrations to list the new integration")
    assert len(listed) == 1, f"ListIntegrations lists the integration {len(listed)} times"
    item = listed[0]
    assert (item["DomainName"], item.get("ObjectTypeName")) == (domain, otype), (
        f"listed with domain match {item['DomainName'] == domain}, object type {item.get('ObjectTypeName')!r}"
    )
    assert item["Tags"] == {"sim2real": CHECK}, f"listed with tags {item.get('Tags')!r}"

    deleted = cp.delete_integration(DomainName=domain, Uri=uri)
    assert deleted.get("Message") == "Deleted", f"delete answered {deleted.get('Message')!r}"
    remaining = _poll(lambda: [i["Uri"] for i in _domain_integrations(cp, domain)],
                      lambda uris: uri not in uris, ctx, "ListIntegrations to drop the integration")
    assert uri not in remaining, "ListIntegrations still lists the deleted integration"
    gone = _poll(lambda: _outcome(lambda: cp.get_integration(DomainName=domain, Uri=uri)),
                 lambda r: r[0] != "ok", ctx, "GetIntegration to stop finding the integration")
    assert gone == (
        "ResourceNotFoundException", f"Integration URI ({uri}) not found for DomainName ({domain})"
    ), f"after delete, get answered {gone!r}"
    again = _outcome(lambda: cp.delete_integration(DomainName=domain, Uri=uri))
    assert again == ("ResourceNotFoundException", "Integration not found"), (
        f"a second delete of the integration answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
