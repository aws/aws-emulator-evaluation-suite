"""s3-file-row-missing-unique-key-dead-lettered-and-reprocessable."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-file-row-missing-unique-key-dead-lettered-and-reprocessable"
GROUP = "dead-letter"
SERVICES = ["appflow", "customer-profiles", "sqs"]

_TYPE = "OrderTicket"
_COLUMNS = ["owner", "ticket", "summary"]
_NO_KEY = "The UNIQUE key or PROFILE key does not exist in the profile object"


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60))


def _until(probe, what, budget_s):
    """Polls ``probe`` until it returns something truthy and returns it; raises naming ``what``."""
    end = time.monotonic() + budget_s
    while not (got := probe()):
        assert time.monotonic() < end, f"{what} within {budget_s:.0f}s"
        time.sleep(2)
    return got


def _letters(sqs, url):
    """One receive from the dead-letter queue: (body text, attribute strings) per message, deleted."""
    msgs = sqs.receive_message(
        QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5, MessageAttributeNames=["All"]
    ).get("Messages", [])
    for m in msgs:
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return [(m["Body"], {k: v.get("StringValue") for k, v in m.get("MessageAttributes", {}).items()}) for m in msgs]


def _profiles_for(cp, domain, owner):
    return cp.search_profiles(DomainName=domain, KeyName="_account", Values=[owner]).get("Items", [])


def _tickets(cp, domain, profile_id):
    """Ticket values of every object of the type attached to the profile, across pages."""
    out, kw = [], {"DomainName": domain, "ObjectTypeName": _TYPE, "ProfileId": profile_id}
    while True:
        page = cp.list_profile_objects(**kw)
        out += [json.loads(o["Object"]).get("ticket") for o in page.get("Items", [])]
        if not page.get("NextToken"):
            return out
        kw["NextToken"] = page["NextToken"]


def _empty_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]} for v in page.get("Versions", [])]
        doomed += [{"Key": v["Key"], "VersionId": v["VersionId"]} for v in page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=bucket)


def _drop_domain(cp, domain):
    cp.delete_domain(DomainName=domain)
    end = time.monotonic() + 120
    while True:
        try:
            cp.get_domain(DomainName=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < end, "the profiles domain still reads back 120s after its delete"
        time.sleep(2)


def _drop_flow(af, cp, domain, uri, flow):
    """Waits for any run to end, removes the integration and its flow, and waits until it is gone."""
    end = time.monotonic() + 240
    while any(
        r.get("executionStatus") in ("InProgress", "CancelStarted")
        for r in af.describe_flow_execution_records(flowName=flow).get("flowExecutions", [])
    ):
        assert time.monotonic() < end, "a flow run was still in progress 240s into teardown"
        time.sleep(2)
    _teardown(lambda: cp.delete_integration(DomainName=domain, Uri=uri), "ResourceNotFoundException")()
    _teardown(lambda: af.delete_flow(flowName=flow, forceDelete=True), "ResourceNotFoundException")()
    while True:
        try:
            af.describe_flow(flowName=flow)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < end, "the flow still describes after its delete"
        time.sleep(2)


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "concern:data-plane",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A file row lacking the field its UNIQUE key reads is written to the domain's dead-letter queue
    with that error and ingests nothing, while the file's other row attaches; re-sending the
    dead-lettered object with the field added attaches it too.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/enable-customer-profiles.html
    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/customerprofiles-s3-integration.html
    """
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    sqs = ctx.client("sqs")
    cp = ctx.client("customer-profiles")
    af = ctx.client("appflow")

    key_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AccountAdministers",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "ProfilesEncryptsDomainData",
                "Effect": "Allow",
                "Principal": {"Service": "profile.amazonaws.com"},
                "Action": ["kms:GenerateDataKey", "kms:CreateGrant", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            },
        ],
    }
    key_arn = kms.create_key(
        Description="sim2real profiles domain and flow key",
        Policy=json.dumps(key_policy),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    # Registered first so it runs last, once the domain and the flow that use the key are gone.
    ctx.on_cleanup(
        _teardown(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7), "NotFoundException")
    )

    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-cpfile-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue"))
    qarn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "profile.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": qarn,
                            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
                        }
                    ],
                }
            )
        },
    )

    bucket = ctx.unique_name("sim2real-xsvc-cpsrc-").lower().replace(".", "-")[:63]
    # us-east-1 takes no location constraint; every other Region names itself.
    where = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "appflow.amazonaws.com"},
                        "Action": ["s3:ListBucket", "s3:GetObject"],
                        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
                    }
                ],
            }
        ),
    )

    domain = ctx.unique_name("sim2real-xsvc-cpfile-").replace(".", "-")
    cp.create_domain(
        DomainName=domain,
        DefaultExpirationDays=2,
        DefaultEncryptionKey=key_arn,
        DeadLetterQueueUrl=url,
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _drop_domain(cp, domain), "ResourceNotFoundException"))
    # Naming the queue sends it one empty test message; it is consumed before the file is read.
    first = []
    _until(lambda: first.extend(_letters(sqs, url)) or first, "the domain's test message never arrived", 120)
    assert [b for b, _ in first] == ["{}"], f"the queue first received {first!r}, expected one '{{}}' message"

    cp.put_profile_object_type(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        Description="order tickets keyed by ticket number",
        AllowProfileCreation=True,
        Fields={
            "owner": {"ContentType": "STRING", "Source": "_source.owner", "Target": "_profile.AccountNumber"},
            "ticket": {"ContentType": "STRING", "Source": "_source.ticket", "Target": "_profile.Attributes.ticket"},
            "summary": {"ContentType": "STRING", "Source": "_source.summary", "Target": "_profile.Attributes.summary"},
        },
        Keys={
            "_account": [{"StandardIdentifiers": ["PROFILE"], "FieldNames": ["owner"]}],
            "ticketKey": [{"StandardIdentifiers": ["UNIQUE"], "FieldNames": ["ticket"]}],
        },
    )

    good_owner, bad_owner = ctx.unique_name("acct-file-ok-"), ctx.unique_name("acct-file-nokey-")
    good_ticket = ctx.unique_name("TK-")
    rows = [",".join(_COLUMNS), f"{good_owner},{good_ticket},kettle leaks", f"{bad_owner},,lid cracked"]
    s3.put_object(Bucket=bucket, Key="tickets/batch.csv", Body=("\n".join(rows) + "\n").encode())

    flow = ctx.unique_name("sim2real-xsvc-cpflow-").replace(".", "-")
    tasks = [{"TaskType": "Filter", "SourceFields": _COLUMNS, "ConnectorOperator": {"S3": "PROJECTION"}}]
    tasks += [
        {"TaskType": "Map", "SourceFields": [c], "DestinationField": c, "ConnectorOperator": {"S3": "NO_OP"}, "TaskProperties": {}}
        for c in _COLUMNS
    ]
    uri = cp.put_integration(
        DomainName=domain,
        ObjectTypeName=_TYPE,
        FlowDefinition={
            "FlowName": flow,
            "KmsArn": key_arn,
            "Description": "tickets file",
            "TriggerConfig": {"TriggerType": "OnDemand"},
            "SourceFlowConfig": {
                "ConnectorType": "S3",
                "SourceConnectorProperties": {"S3": {"BucketName": bucket, "BucketPrefix": "tickets"}},
            },
            "Tasks": tasks,
        },
        Tags={"sim2real": CHECK},
    )["Uri"]
    flow_name = uri.split(":", 5)[5].removeprefix("flow/")
    ctx.on_cleanup(lambda: _drop_flow(af, cp, domain, uri, flow_name))

    run_id = af.start_flow(flowName=flow_name)["executionId"]

    def _run_state():
        recs = af.describe_flow_execution_records(flowName=flow_name).get("flowExecutions", [])
        state = next((r.get("executionStatus") for r in recs if r.get("executionId") == run_id), None)
        return state if state in ("Successful", "Error", "Canceled") else None

    state = _until(_run_state, "the flow run never finished", _wait_budget(ctx, 300))
    assert state == "Successful", f"the flow run ended {state!r}, expected 'Successful'"

    seen = []
    ended = time.monotonic()
    _until(
        lambda: seen.extend(_letters(sqs, url)) or any(bad_owner in body for body, _ in seen),
        "no dead-letter message named the row without a ticket",
        _wait_budget(ctx, 240),
    )
    # The row that carries its ticket is held out of the queue for three times the keyless
    # row's measured dead-letter latency.
    hold = time.monotonic() + max(10.0, 3 * (time.monotonic() - ended))
    while time.monotonic() < hold:
        seen.extend(_letters(sqs, url))
    letters = [(json.loads(body), attrs) for body, attrs in seen]
    want_row = {"owner": bad_owner, "ticket": "", "summary": "lid cracked"}
    want_attrs = {"DomainName": domain, "ObjectTypeName": _TYPE, "Message": _NO_KEY}
    assert letters == [(want_row, want_attrs)], (
        f"the dead-letter queue received {letters!r}, expected only the keyless row with its error"
    )
    assert _profiles_for(cp, domain, bad_owner) == [], "the dead-lettered row created a profile for its owner"
    good_profile = _until(lambda: _profiles_for(cp, domain, good_owner), "the file's keyed row made no profile", 120)
    held = _tickets(cp, domain, good_profile[0]["ProfileId"])
    assert held == [good_ticket], f"the keyed row's profile holds tickets {held!r}, expected {[good_ticket]!r}"

    # Reprocess: the object read back from the queue, with its ticket filled in, ingests.
    fixed = dict(letters[0][0], ticket=ctx.unique_name("TK-"))
    cp.put_profile_object(DomainName=domain, ObjectTypeName=_TYPE, Object=json.dumps(fixed))
    redone = _until(lambda: _profiles_for(cp, domain, bad_owner), "the reprocessed object made no profile", 120)
    again = _tickets(cp, domain, redone[0]["ProfileId"])
    assert again == [fixed["ticket"]], f"the reprocessed profile holds tickets {again!r}, expected {[fixed['ticket']]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
