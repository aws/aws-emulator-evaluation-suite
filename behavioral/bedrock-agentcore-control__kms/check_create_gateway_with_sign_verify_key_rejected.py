"""create-gateway-with-sign-verify-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-with-sign-verify-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_BUSY = ("CREATING", "UPDATING", "DELETING")
_ROLE_NOT_YET_ASSUMABLE = "Gateway service is not authorized to perform AssumeRole on Gateway role"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, what, budget_s=300.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _error(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _reason(message, key_arn):
    """The KMS reason ahead of the SDK's request-id wrapper, with the key's ARN as ``<key>``."""
    return message.partition(" (Service: Kms")[0].replace(key_arn, "<key>")


def _gateway_status(control, gateway_id):
    try:
        return control.get_gateway(gatewayIdentifier=gateway_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_gateway(control, gateway_id):
    """Delete once the gateway is out of a busy state, then wait until it reads as not found."""
    status = _wait_for(lambda: _gateway_status(control, gateway_id),
                       lambda s: s not in _BUSY, what="gateway settled")
    if status is None:
        return
    try:
        control.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_for(lambda: _gateway_status(control, gateway_id), lambda s: s is None,
              what="gateway deleted")


def _gateway_names(control):
    pages = control.get_paginator("list_gateways").paginate()
    return {item["name"] for page in pages for item in page["items"]}


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


def _new_key(ctx, kms, **spec):
    """A key of the check's own; its deletion is scheduled last, after every gateway is gone."""
    arn = kms.create_key(Description="sim2real gateway encryption key",
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}], **spec)["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=arn, PendingWindowInDays=7),
        "NotFoundException"))
    return arn


def _service_role(ctx, key_arns):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-gwkey-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    key_use = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["kms:CreateGrant", "kms:DescribeKey", "kms:Decrypt", "kms:GenerateDataKey"],
            "Resource": key_arns,
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="gateway-key-use",
                        PolicyDocument=json.dumps(key_use))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="gateway-key-use"),
        "NoSuchEntity"))
    return arn


def _create_gateway(ctx, control, **request):
    """CreateGateway, retried (bounded, with backoff) only while the new role is not assumable yet;
    the delete of whatever it creates is registered at once."""
    for attempt in range(8):
        try:
            created = control.create_gateway(**request)
        except ClientError as exc:
            error = exc.response["Error"]
            if error["Code"] != "ValidationException" or error["Message"] != _ROLE_NOT_YET_ASSUMABLE:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
            continue
        gateway_id = created["gatewayId"]
        ctx.on_cleanup(lambda: _remove_gateway(control, gateway_id))
        return created
    raise AssertionError("unreachable")


def _ready(control, gateway_id):
    status = _wait_for(lambda: _gateway_status(control, gateway_id),
                       lambda s: s not in _BUSY, what="gateway out of CREATING")
    assert status == "READY", f"gateway ended {status!r}, not READY"
    return control.get_gateway(gatewayIdentifier=gateway_id)


def _request(name, role_arn, key_arn):
    return dict(name=name, roleArn=role_arn, protocolType="MCP", authorizerType="AWS_IAM",
                kmsKeyArn=key_arn, tags={"sim2real": CHECK})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A gateway key must allow GenerateDataKey: an asymmetric SIGN_VERIFY key is refused and
    creates nothing, while the same request naming a symmetric key succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")
    signing_arn = _new_key(ctx, kms, KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")
    symmetric_arn = _new_key(ctx, kms)
    role_arn = _service_role(ctx, [signing_arn, symmetric_arn])
    name = ctx.unique_name("sim2real-xsvc-gwkey-")

    code, message = _error(
        lambda: _create_gateway(ctx, control, **_request(name, role_arn, signing_arn)))
    # The refusal names the key and carries the KMS reason.
    assert (code, _reason(message, signing_arn)) == (
        "AccessDeniedException", "<key> key usage is SIGN_VERIFY which is not valid for GenerateDataKey."
    ), f"refusal {code!r}: {message!r}"
    assert name not in _gateway_names(control), "a refused CreateGateway still listed the gateway"

    created = _create_gateway(ctx, control, **_request(name, role_arn, symmetric_arn))
    read = _ready(control, created["gatewayId"])
    assert read["kmsKeyArn"] == symmetric_arn, (
        f"GetGateway kmsKeyArn is {read.get('kmsKeyArn')!r}, not the symmetric key"
    )
    assert name in _gateway_names(control), "the accepted gateway is missing from ListGateways"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
