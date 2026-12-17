"""create-policy-store-alias-without-grant-on-policy-store-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-policy-store-alias-without-grant-on-policy-store-denied"
GROUP = "iam-authorization"
SERVICES = ["iam", "verifiedpermissions"]
_ID = re.compile(r"[A-Za-z0-9/_-]{1,200}")  # PolicyStoreId and PolicyId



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

def _hard_delete_later(ctx, avp, name):
    """Hard-delete alias ``name`` at the end, whether or not a create of it is accepted."""
    ctx.on_cleanup(_deleting(
        lambda n=name: avp.delete_policy_store_alias(aliasName=n, deletionMode="HardDelete"),
        "ResourceNotFoundException",
    ))


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreatePolicyStoreAlias is authorized on the alias and on its policy store: a role granted it
    on the alias ARN alone is refused on the store, and a twin granted both creates the alias.

    Reference: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-store-aliases-control-access.html
    """
    avp = ctx.client("verifiedpermissions")
    iam = ctx.client("iam")

    store = avp.create_policy_store(
        validationSettings={"mode": "OFF"}, description="sim2real alias create scope",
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
    name = "policy-store-alias/" + ctx.unique_name("sim2real-xsvc-")
    alias_arn = f"arn:{partition}:verifiedpermissions:{ctx.region}:{ctx.account}:{name}"
    grant = {"Effect": "Allow", "Action": "verifiedpermissions:CreatePolicyStoreAlias"}
    alias_only = _role(ctx, iam, partition, [dict(grant, Resource=alias_arn)])
    both = _role(ctx, iam, partition, [dict(grant, Resource=[alias_arn, store_arn])])
    only_creds, only_session = _assume(ctx, alias_only)
    both_creds, _ = _assume(ctx, both)
    as_only = ctx.client("verifiedpermissions", creds=only_creds)
    as_both = ctx.client("verifiedpermissions", creds=both_creds)

    _hard_delete_later(ctx, avp, name)
    refused = _answer(lambda: as_only.create_policy_store_alias(aliasName=name, policyStoreId=store_id))
    assert refused == (
        "AccessDeniedException",
        f"User: {only_session} is not authorized to perform: "
        f"verifiedpermissions:CreatePolicyStoreAlias on resource: {store_arn} "
        "because no identity-based policy allows the verifiedpermissions:CreatePolicyStoreAlias action",
    ), f"the alias-only role's create answered {refused!r}"
    missing = _answer(lambda: avp.get_policy_store_alias(aliasName=name))
    assert missing[0] == "ResourceNotFoundException", (
        f"after the refused create the alias read answered {missing[0]!r}"
    )

    made = _once_role_works(
        lambda: as_both.create_policy_store_alias(aliasName=name, policyStoreId=store_id)
    )
    assert made[0] == "ok", f"the role granted alias and store could not create the alias: {made!r}"
    assert made[1]["aliasArn"] == alias_arn, "the created alias has another ARN than the granted one"
    read = avp.get_policy_store_alias(aliasName=name)
    assert (read["policyStoreId"], read["state"]) == (store_id, "Active"), (
        f"the created alias reads state {read['state']!r}; same store: {read['policyStoreId'] == store_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
