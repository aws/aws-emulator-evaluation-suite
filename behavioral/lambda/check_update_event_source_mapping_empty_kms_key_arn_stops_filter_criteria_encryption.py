"""update-event-source-mapping-empty-kms-key-arn-stops-filter-criteria-encryption."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-source-mapping-empty-kms-key-arn-stops-filter-criteria-encryption"
GROUP = "event-source-mappings"
SERVICES = ["lambda"]
_SQS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaSQSQueueExecutionRole"
_PATTERN = json.dumps({"body": {"kind": ["keep"]}})


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _zip(body: str) -> bytes:
    """A deployment package holding one handler module whose source is ``body``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", body)
    return buf.getvalue()


def _handler(word: str) -> bytes:
    """A package whose handler answers ``{"word": word}``."""
    return _zip(f"def handler(event, context):\n    return {{'word': {word!r}}}\n")


def _make_role(ctx, iam, *policies: str) -> str:
    """An execution role of this check's own carrying the given AWS managed policies."""
    name = ctx.unique_name("sim2real-fn-role-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for pol in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
        ctx.on_cleanup(_teardown(
            lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_fn(ctx, lam, name: str, role: str, code: dict) -> dict:
    """CreateFunction, retried only while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code=code, Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settle(lam, name)
    return made


def _settle(lam, name: str, qualifier: str | None = None) -> dict:
    """Poll until the function is Active with no update in progress; raise on Failed."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name, **extra)
        assert cfg.get("State") != "Failed", f"function entered Failed: {cfg.get('StateReason')!r}"
        assert cfg.get("LastUpdateStatus") != "Failed", (
            f"update failed: {cfg.get('LastUpdateStatusReason')!r}")
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        assert time.monotonic() < deadline, f"function not settled: {cfg.get('State')!r}"
        time.sleep(1)


def _own_key(ctx, kms, fn_arn: str) -> str:
    """A symmetric key of this check's own that Lambda may decrypt for this function only."""
    partition = fn_arn.split(":")[1]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LambdaDecryptsFilters", "Effect": "Allow",
             "Principal": {"Service": f"lambda.{ctx.region}.amazonaws.com"},
             "Action": "kms:Decrypt", "Resource": "*",
             "Condition": {"StringEquals": {"kms:EncryptionContext:aws:lambda:FunctionArn": fn_arn}}},
        ],
    }
    key = kms.create_key(Description=f"sim2real {CHECK}", Policy=json.dumps(policy),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7),
                             "NotFoundException"))
    return key


def _mapping_state(lam, uuid: str, want: str) -> dict:
    """Poll GetEventSourceMapping until the mapping reaches ``want``."""
    deadline = time.monotonic() + 120
    while True:
        esm = lam.get_event_source_mapping(UUID=uuid)
        if esm["State"] == want:
            return esm
        assert time.monotonic() < deadline, f"mapping stuck in {esm['State']!r}, wanted {want!r}"
        time.sleep(1)


def _delete_mapping(lam, uuid: str) -> None:
    """Delete the mapping and wait until it reads as not found, so its key can go after it."""
    try:
        lam.delete_event_source_mapping(UUID=uuid)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        try:
            lam.get_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        assert time.monotonic() < deadline, "event source mapping still present after delete"
        time.sleep(2)


def _listed(lam, fn: str, uuid: str) -> dict:
    """This mapping as ListEventSourceMappings shows it."""
    for page in lam.get_paginator("list_event_source_mappings").paginate(FunctionName=fn):
        for esm in page["EventSourceMappings"]:
            if esm["UUID"] == uuid:
                return esm
    raise AssertionError("the mapping is missing from ListEventSourceMappings")


def _create_mapping(lam, **kwargs) -> dict:
    """CreateEventSourceMapping, retried only while the role's queue grant is propagating."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_event_source_mapping(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "execution role" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSLambdaSQSQueueExecutionRole")
def run(ctx) -> None:
    """UpdateEventSourceMapping with an empty KMSKeyArn stops customer-key encryption of the filter:
    the key leaves the mapping, the filter is kept, and the listing no longer redacts it.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    sqs = ctx.client("sqs")
    fn = ctx.unique_name("sim2real-esm-kms-")[:64]
    queue = ctx.unique_name("sim2real-esm-kms-q-")[:80]
    url = sqs.create_queue(QueueName=queue, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    role = _make_role(ctx, iam, _SQS_POLICY)
    fn_arn = _create_fn(ctx, lam, fn, role, {"ZipFile": _handler("unused")})["FunctionArn"]
    key = _own_key(ctx, kms, fn_arn)

    made = _create_mapping(lam, EventSourceArn=queue_arn, FunctionName=fn, Enabled=False,
                           BatchSize=1, FilterCriteria={"Filters": [{"Pattern": _PATTERN}]},
                           KMSKeyArn=key)
    uuid = made["UUID"]
    ctx.on_cleanup(lambda: _delete_mapping(lam, uuid))
    enc = _mapping_state(lam, uuid, "Disabled")
    assert enc.get("KMSKeyArn") == key, "the mapping does not name the customer key it was created with"
    assert enc.get("FilterCriteria") == {"Filters": [{"Pattern": _PATTERN}]}, (
        f"GetEventSourceMapping did not decrypt the filter: {enc.get('FilterCriteria')!r}")
    redacted = _listed(lam, fn, uuid)
    assert redacted.get("FilterCriteria") is None, (
        f"the listing showed a customer-key filter: {redacted.get('FilterCriteria')!r}")

    lam.update_event_source_mapping(UUID=uuid, KMSKeyArn="")
    plain = _mapping_state(lam, uuid, "Disabled")
    assert "KMSKeyArn" not in plain, f"the mapping still names a key: {plain.get('KMSKeyArn')!r}"
    assert plain.get("FilterCriteria") == {"Filters": [{"Pattern": _PATTERN}]}, (
        f"clearing the key changed the filter to {plain.get('FilterCriteria')!r}")
    shown = _listed(lam, fn, uuid)
    assert shown.get("FilterCriteria") == {"Filters": [{"Pattern": _PATTERN}]}, (
        f"the listing still redacts the filter: {shown.get('FilterCriteria')!r}")
    assert "KMSKeyArn" not in shown, "the listing still names the customer key"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
