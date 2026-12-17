"""alias-arn-as-iam-resource-grants-no-action-on-its-policy-store-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-arn-as-iam-resource-grants-no-action-on-its-policy-store-denied"
GROUP = "iam-authorization"
SERVICES = ["iam", "verifiedpermissions"]
_ID = re.compile(r"[A-Za-z0-9/_-]{1,200}")  # PolicyStoreId and PolicyId

_PERMIT = (
    'permit(principal == Reader::"r1", action == Action::"open", '
    'resource == Ledger::"l1");'
)
_REQUEST = {
    "principal": {"entityType": "Reader", "entityId": "r1"},
    "action": {"actionType": "Action", "actionId": "open"},
    "resource": {"entityType": "Ledger", "entityId": "l1"},
}


def _deleting(undo, *missing):
    """A cleanup that runs ``undo`` and tolerates only the ``missing`` codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _answer(fn):
    """``("ok", response)`` when ``fn`` succeeds, else the refusal's ``(code, message)``."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _once_role_works(fn):
    """``fn()`` retried while a fresh role's grant or session is not yet honoured."""
    for attempt in range(10):
        got = _answer(fn)
        if got[0] not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == 9:
            return got
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _role(ctx, iam, partition, statements):
    """A role this account may assume, carrying ``statements`` as its only inline policy."""
    name = ctx.unique_name("sim2real-xsvc-vpalias-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_deleting(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name, PolicyName="alias-scope",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(_deleting(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="alias-scope"), "NoSuchEntity"
    ))
    return arn


def _assume(ctx, role_arn):
    """Session credentials and the assumed-role ARN for ``role_arn``, waiting out its trust."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            out = sts.assume_role(RoleArn=role_arn, RoleSessionName="alias-user")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
            continue
        c = out["Credentials"]
        creds = {
            "aws_access_key_id": c["AccessKeyId"],
            "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"],
        }
        return creds, out["AssumedRoleUser"]["Arn"]
    raise AssertionError("unreachable")


def _alias(ctx, avp, store_id):
    """A new alias of ``store_id``: its name and ARN, hard-deleted at the end."""
    name = "policy-store-alias/" + ctx.unique_name("sim2real-xsvc-")
    out = avp.create_policy_store_alias(aliasName=name, policyStoreId=store_id)
    ctx.on_cleanup(_deleting(
        lambda n=name: avp.delete_policy_store_alias(aliasName=n, deletionMode="HardDelete"),
        "ResourceNotFoundException",
    ))
    arn = out["aliasArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:verifiedpermissions:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"alias ARN {arn!r} is not the documented form for {name!r}"
    return name, arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IsAuthorized granted on an alias ARN does not grant it on the policy store behind the
    alias: through the alias that role is refused, while a twin granted on the store ARN is allowed.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-store-aliases.html
    """
    avp = ctx.client("verifiedpermissions")
    iam = ctx.client("iam")

    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"}, description="sim2real alias resource scope",
        tags={"sim2real": CHECK},
    )
    store_id, store_arn = store["policyStoreId"], store["arn"]
    ctx.on_cleanup(_deleting(
        lambda s=store_id: avp.delete_policy_store(policyStoreId=s), "ResourceNotFoundException"
    ))
    assert re.fullmatch(
        rf"arn:[^:]+:verifiedpermissions::{ctx.account}:policy-store/{re.escape(store_id)}", store_arn
    ), f"policy store ARN {store_arn!r} is not the documented form"
    assert _ID.fullmatch(store_id), f"policy store id {store_id!r} is not the documented form"
    partition = store_arn.split(":")[1]
    policy_id = avp.create_policy(
        policyStoreId=store_id, definition={"static": {"statement": _PERMIT}}
    )["policyId"]
    ctx.on_cleanup(_deleting(
        lambda p=policy_id: avp.delete_policy(policyStoreId=store_id, policyId=p),
        "ResourceNotFoundException",
    ))
    assert _ID.fullmatch(policy_id) and policy_id != store_id, (
        f"policy id {policy_id!r} is not the documented form or repeats the store id"
    )
    alias, alias_arn = _alias(ctx, avp, store_id)

    use_alias = {"Effect": "Allow", "Action": "verifiedpermissions:GetPolicyStoreAlias",
                 "Resource": alias_arn}
    on_store = _role(ctx, iam, partition, [use_alias, {
        "Effect": "Allow", "Action": "verifiedpermissions:IsAuthorized", "Resource": store_arn}])
    on_alias = _role(ctx, iam, partition, [use_alias, {
        "Effect": "Allow", "Action": "verifiedpermissions:IsAuthorized", "Resource": alias_arn}])
    store_creds, _ = _assume(ctx, on_store)
    alias_creds, alias_session = _assume(ctx, on_alias)
    as_store = ctx.client("verifiedpermissions", creds=store_creds)
    as_alias = ctx.client("verifiedpermissions", creds=alias_creds)

    allowed = _once_role_works(lambda: as_store.is_authorized(policyStoreId=alias, **_REQUEST))
    assert allowed[0] == "ok", f"the store-granted twin was refused through the alias: {allowed!r}"
    assert allowed[1]["decision"] == "ALLOW", f"the twin's decision was {allowed[1]['decision']!r}"
    assert allowed[1]["determiningPolicies"] == [{"policyId": policy_id}], (
        f"the twin decided with {allowed[1]['determiningPolicies']!r}, not the store's one policy"
    )

    # The alias-granted role's own grant is live: it may read the alias it names.
    seen = _once_role_works(lambda: as_alias.get_policy_store_alias(aliasName=alias))
    assert seen[0] == "ok", f"the alias-granted role could not read its alias: {seen!r}"
    assert seen[1]["policyStoreId"] == store_id, "the alias read back points at another store"

    denied = _answer(lambda: as_alias.is_authorized(policyStoreId=alias, **_REQUEST))
    refusal = (
        "AccessDeniedException",
        f"User: {alias_session} is not authorized to perform: "
        f"verifiedpermissions:IsAuthorized on resource: {store_arn} "
        "because no identity-based policy allows the verifiedpermissions:IsAuthorized action",
    )
    assert denied == refusal, (
        f"IsAuthorized through the alias by the alias-granted role answered {denied!r}"
    )
    by_id = _answer(lambda: as_alias.is_authorized(policyStoreId=store_id, **_REQUEST))
    assert by_id == refusal, f"the alias-granted role's IsAuthorized by store id answered {by_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
