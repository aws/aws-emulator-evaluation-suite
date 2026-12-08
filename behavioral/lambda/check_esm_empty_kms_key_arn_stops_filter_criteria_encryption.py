"""esm-empty-kms-key-arn-stops-filter-criteria-encryption."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "esm-empty-kms-key-arn-stops-filter-criteria-encryption"
GROUP = "event-source-mapping"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_FILTER = {"Filters": [{"Pattern": json.dumps({"body": {"tier": ["gold"]}})}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", "def handler(event, context):\n    return None\n")
    return buf.getvalue()


def _key_policy(account: str, region: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdministers", "Effect": "Allow",
             "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LambdaDecryptsForThisAccount", "Effect": "Allow",
             "Principal": {"Service": f"lambda.{region}.amazonaws.com"},
             "Action": "kms:Decrypt", "Resource": "*",
             "Condition": {"StringEquals": {"aws:SourceAccount": account}}},
        ],
    })


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it is gone, so its key is retired only afterwards."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("event source mapping still present 120 s after its delete")
        time.sleep(2)


def _settled_mapping(lam, uuid: str) -> dict:
    """The mapping once it has left Creating/Updating; it is created and kept Disabled."""
    deadline = time.monotonic() + 180
    while True:
        esm = lam.get_event_source_mapping(UUID=uuid)
        if esm["State"] == "Disabled":
            return esm
        assert esm["State"] in ("Creating", "Updating", "Disabling"), (
            f"mapping reached state {esm['State']!r}: {esm.get('StateTransitionReason')!r}"
        )
        assert time.monotonic() < deadline, f"mapping still {esm['State']!r} after 180 s"
        time.sleep(2)


def _listed(lam, fn: str, uuid: str) -> dict:
    """The mapping as ListEventSourceMappings shows it, filtered to the check's function."""
    for page in lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn):
        for item in page["EventSourceMappings"]:
            if item["UUID"] == uuid:
                return item
    raise AssertionError("the mapping is missing from ListEventSourceMappings for its function")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A mapping whose filter criteria are encrypted with a customer key lists them as null; an
    UpdateEventSourceMapping with an empty KMSKeyArn drops the key, and the list then shows them.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-eventfiltering.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    sqs = ctx.client("sqs")
    kms = ctx.client("kms")
    fn = ctx.unique_name("sim2real-esm-kms-")
    role_name = ctx.unique_name("sim2real-esm-kms-role-")
    queue_name = ctx.unique_name("sim2real-esm-kms-q-")

    key_arn = kms.create_key(
        Description=f"sim2real {CHECK}", Policy=_key_policy(ctx.account, ctx.region),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7),
        "NotFoundException"))

    queue_url = sqs.create_queue(QueueName=queue_name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="read-own-queue", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": queue_arn, "Action": [
            "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-own-queue"),
        "NoSuchEntity"))

    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or not (err["Code"] == "InvalidParameterValueException"
                                    and "cannot be assumed by Lambda" in err.get("Message", "")):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))

    # The role's queue permissions are checked at create; retry only while they propagate.
    delay = 2.0
    for attempt in range(10):
        try:
            uuid = lam.create_event_source_mapping(
                FunctionName=fn, EventSourceArn=queue_arn, Enabled=False, BatchSize=1,
                FilterCriteria=_FILTER, KMSKeyArn=key_arn, Tags={"sim2real": CHECK},
            )["UUID"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidParameterValueException" or (
                    "permission" not in err.get("Message", "").lower()):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(lambda u=uuid: _delete_mapping(lam, u))

    encrypted = _settled_mapping(lam, uuid)
    assert encrypted.get("KMSKeyArn") == key_arn, (
        f"the mapping reports KMSKeyArn {'set' if encrypted.get('KMSKeyArn') else 'unset'}, "
        f"expected the check's key"
    )
    assert encrypted.get("FilterCriteria") == _FILTER, (
        f"GetEventSourceMapping returned filter criteria {encrypted.get('FilterCriteria')!r}"
    )
    listed_encrypted = _listed(lam, fn, uuid)
    assert listed_encrypted.get("FilterCriteria") is None, (
        f"with a customer key the list showed filter criteria "
        f"{listed_encrypted.get('FilterCriteria')!r}, expected null"
    )

    lam.update_event_source_mapping(UUID=uuid, KMSKeyArn="")
    cleared = _settled_mapping(lam, uuid)
    assert not cleared.get("KMSKeyArn"), "after an empty KMSKeyArn the mapping still names a key"
    assert cleared.get("FilterCriteria") == _FILTER, (
        f"dropping the key changed the filter criteria to {cleared.get('FilterCriteria')!r}"
    )
    deadline = time.monotonic() + 60
    while True:
        listed_plain = _listed(lam, fn, uuid)
        if listed_plain.get("FilterCriteria") is not None:
            break
        assert time.monotonic() < deadline, (
            "60 s after the key was dropped the list still shows the filter criteria as null"
        )
        time.sleep(2)
    assert listed_plain["FilterCriteria"] == _FILTER, (
        f"the list shows filter criteria {listed_plain['FilterCriteria']!r}, expected the filter"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
