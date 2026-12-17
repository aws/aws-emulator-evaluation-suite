"""create-gateway-with-disabled-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-gateway-with-disabled-key-rejected"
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


#: DeleteGateway's refusal while the gateway's role, made moments before, has no valid session yet.
_ENCRYPT_REFUSED = "Failed to encrypt data with the Gateway encryption key, "
_TOKEN_NOT_YET_VALID = _ENCRYPT_REFUSED + "The security token included in the request is invalid."


def _delete_gateway(control, gateway_id) -> bool:
    """DeleteGateway: True once sent, or already gone; False while the role is not yet usable."""
    try:
        control.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        error = exc.response["Error"]
        if error["Code"] == "ResourceNotFoundException":
            return True
        if (error["Code"], error.get("Message", "")) == ("ValidationException", _TOKEN_NOT_YET_VALID):
            return False
        raise
    return True


def _remove_gateway(control, gateway_id):
    """Delete once the gateway is out of a busy state, then wait until it reads as not found.

    Do not give up on the first refusal: a gateway accepted seconds after its role was made can
    refuse its own delete while that role has no valid session yet, and is left READY."""
    status = _wait_for(lambda: _gateway_status(control, gateway_id),
                       lambda s: s not in _BUSY, what="gateway settled")
    if status is None:
        return
    _wait_for(lambda: _delete_gateway(control, gateway_id), bool,
              what="DeleteGateway accepted", budget_s=120.0)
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


def _role_not_yet_usable(error, role_arn, key_arn):
    """Is ``error`` the gateway's refusal to encrypt because the role made moments before has not
    reached it yet: its session token is still invalid, or its key-use policy is not yet seen
    (this role, this key, no identity policy allowing GenerateDataKey)."""
    role_name = role_arn.rsplit("/", 1)[-1]
    message = error.get("Message", "")
    if error["Code"] != "ValidationException" or not message.startswith(_ENCRYPT_REFUSED):
        return False
    reason = message[len(_ENCRYPT_REFUSED):]
    return message == _TOKEN_NOT_YET_VALID or (
        reason.startswith("User: ") and f":assumed-role/{role_name}/" in reason
        and reason.endswith(f"is not authorized to perform: kms:GenerateDataKey on resource: "
                            f"{key_arn} because no identity-based policy allows the "
                            f"kms:GenerateDataKey action"))


def _create_unless_disabled(ctx, control, name, role_arn, key_arn):
    """CreateGateway, or None while the service still refuses the key as disabled, or cannot yet
    use the role made moments before."""
    try:
        return _create_gateway(ctx, control, **_request(name, role_arn, key_arn))
    except ClientError as exc:
        error = exc.response["Error"]
        if error["Code"] == "AccessDeniedException" and _reason(error.get("Message", ""), key_arn) \
                == "<key> is disabled.":
            return None
        if _role_not_yet_usable(error, role_arn, key_arn):
            return None
        raise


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
    """CreateGateway with a disabled customer managed key is refused with the key's KMS state and
    creates nothing; the identical request succeeds once the key is enabled again.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-encryption.html
    """
    kms = ctx.client("kms")
    control = ctx.client("bedrock-agentcore-control")
    key_arn = _new_key(ctx, kms)
    role_arn = _service_role(ctx, [key_arn])
    kms.disable_key(KeyId=key_arn)
    name = ctx.unique_name("sim2real-xsvc-gwkey-")

    code, message = _error(lambda: _create_gateway(ctx, control, **_request(name, role_arn, key_arn)))
    # The refusal names the key and carries the KMS reason.
    assert (code, _reason(message, key_arn)) == (
        "AccessDeniedException", "<key> is disabled."
    ), f"refusal {code!r}: {message!r}"
    assert name not in _gateway_names(control), "a refused CreateGateway still listed the gateway"

    kms.enable_key(KeyId=key_arn)
    state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    assert state == "Enabled", f"key state after EnableKey is {state!r}"
    # The key's new state, and the new role, reach the gateway service after a short delay; retry
    # only those refusals.
    created = _wait_for(lambda: _create_unless_disabled(ctx, control, name, role_arn, key_arn),
                        lambda c: c is not None, what="CreateGateway accepting the enabled key",
                        budget_s=120.0)
    read = _ready(control, created["gatewayId"])
    assert read["kmsKeyArn"] == key_arn, f"GetGateway kmsKeyArn is {read.get('kmsKeyArn')!r}"
    assert name in _gateway_names(control), "the accepted gateway is missing from ListGateways"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
