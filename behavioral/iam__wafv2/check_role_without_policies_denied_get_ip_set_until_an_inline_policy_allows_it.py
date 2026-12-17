"""role-without-policies-denied-get-ip-set-until-an-inline-policy-allows-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "role-without-policies-denied-get-ip-set-until-an-inline-policy-allows-it"
GROUP = "identity-policy"
SERVICES = ["iam", "wafv2"]

_SCOPE = "REGIONAL"
# A new role or grant is refused, or its session token unrecognised, until it propagates.
_PROPAGATING = ("AccessDenied", "AccessDeniedException", "UnrecognizedClientException")
_SESSION = "ipset-reader"
_ADDRESSES = ["192.0.2.0/24", "198.51.100.7/32"]
_POLICY_NAME = "read-one-ip-set"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises.

    A session token not yet recognised is waited out, boundedly, before the refusal is read.
    """
    delay = 1.0
    for attempt in range(10):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnrecognizedClientException" and attempt < 9:
                time.sleep(delay)
                delay = min(delay * 2, 8.0)
                continue
            return code, exc.response["Error"].get("Message", "")
        raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")
    raise AssertionError("the call was never answered")


def _until_allowed(fn, what: str):
    """Call ``fn`` until IAM stops refusing it: a new role or grant takes a moment to apply."""
    delay = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _PROPAGATING:
                raise
            if attempt == 9:
                raise AssertionError(f"{what} was still refused after the grant: {exc}") from exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} never ran")


def _delete_ip_set(waf, name: str, set_id: str) -> None:
    token = waf.get_ip_set(Name=name, Scope=_SCOPE, Id=set_id)["LockToken"]
    waf.delete_ip_set(Name=name, Scope=_SCOPE, Id=set_id, LockToken=token)


def _delete_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _masked(message: str, caller: str, arn: str) -> str:
    return message.replace(caller, "<caller>").replace(arn, "<ip-set-arn>")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role with no policies is refused GetIPSet on an IP set in its own account; an inline
    policy granting that one action on that ARN admits it, and UpdateIPSet stays refused.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies.html
    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/security_iam_service-with-iam.html
    """
    waf = ctx.client("wafv2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    set_name = ctx.unique_name("sim2real-xsvc-waf-noperm-")
    created = waf.create_ip_set(
        Name=set_name, Scope=_SCOPE, IPAddressVersion="IPV4", Addresses=_ADDRESSES,
        Description="sim2real default-deny subject",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Summary"]
    set_id, set_arn = created["Id"], created["ARN"]
    ctx.on_cleanup(_teardown(lambda: _delete_ip_set(waf, set_name, set_id),
                             "WAFNonexistentItemException"))

    # Positive control: the same read succeeds for a principal that holds the permission.
    own = waf.get_ip_set(Name=set_name, Scope=_SCOPE, Id=set_id)["IPSet"]
    assert sorted(own["Addresses"]) == sorted(_ADDRESSES), (
        f"the creator read addresses {own['Addresses']!r}, expected {_ADDRESSES!r}"
    )

    role = ctx.unique_name("sim2real-xsvc-waf-noperm-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))

    attached = iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
    inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
    assert attached == [] and inline == [], (
        f"a new role carried policies: attached {attached!r}, inline {inline!r}"
    )

    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"],
        "AssumeRole on the new role",
    )
    as_role = ctx.client("wafv2", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    caller = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{_SESSION}"

    code, message = _refusal(lambda: as_role.get_ip_set(Name=set_name, Scope=_SCOPE, Id=set_id))
    assert (code, _masked(message, caller, set_arn)) == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: wafv2:GetIPSet on resource: "
        "<ip-set-arn> because no identity-based policy allows the wafv2:GetIPSet action",
    ), f"a role with no policies read the IP set refused as {code!r}: {_masked(message, caller, set_arn)!r}"

    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "wafv2:GetIPSet", "Resource": set_arn}],
    }
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(grant))

    read = _until_allowed(
        lambda: as_role.get_ip_set(Name=set_name, Scope=_SCOPE, Id=set_id),
        "GetIPSet under the inline grant",
    )
    assert read["IPSet"]["ARN"] == set_arn and sorted(read["IPSet"]["Addresses"]) == sorted(
        _ADDRESSES
    ), f"the granted role read {read['IPSet'].get('Addresses')!r} from a set of another identity"

    code, message = _refusal(lambda: as_role.update_ip_set(
        Name=set_name, Scope=_SCOPE, Id=set_id, Addresses=["203.0.113.9/32"],
        LockToken=read["LockToken"],
    ))
    assert (code, _masked(message, caller, set_arn)) == (
        "AccessDeniedException",
        "User: <caller> is not authorized to perform: wafv2:UpdateIPSet on resource: "
        "<ip-set-arn> because no identity-based policy allows the wafv2:UpdateIPSet action",
    ), f"an ungranted UpdateIPSet was refused as {code!r}: {_masked(message, caller, set_arn)!r}"

    after = waf.get_ip_set(Name=set_name, Scope=_SCOPE, Id=set_id)["IPSet"]["Addresses"]
    assert sorted(after) == sorted(_ADDRESSES), (
        f"the refused update still changed the addresses to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
