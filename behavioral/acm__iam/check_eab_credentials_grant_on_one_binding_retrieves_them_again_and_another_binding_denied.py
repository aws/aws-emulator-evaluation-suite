"""eab-credentials-grant-on-one-binding-retrieves-them-again-and-another-binding-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eab-credentials-grant-on-one-binding-retrieves-them-again-and-another-binding-denied"
GROUP = "permissions"
SERVICES = ["acm", "iam"]

_POLICY_NAME = "read-one-binding-credentials"
_NOT_YET = frozenset({
    "InvalidClientTokenId", "UnrecognizedClientException", "InvalidSignatureException",
    "AccessDeniedException",
})
_KEY_NOT_YET = _NOT_YET - {"AccessDeniedException"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, *, attempts: int = 10):
    """(code, message) of the error ``fn`` raises once IAM honours the new key; a success raises."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            result = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in _KEY_NOT_YET or attempt == attempts - 1:
                return code, exc.response["Error"]["Message"]
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
            continue
        raise AssertionError(f"expected the call to be refused, but it succeeded: {type(result)!r}")


def _after_grant_settles(call, *, attempts: int = 10):
    """Run ``call`` until IAM honours the new key, grant or role, backing off from 1 s."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _NOT_YET or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _principal(ctx, iam, policy: dict):
    """An IAM user carrying only ``policy`` inline, and the credentials it signs with."""
    name = ctx.unique_name("sim2real-xsvc-eab-")[:64]
    arn = iam.create_user(UserName=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=name), "NoSuchEntity"))
    iam.put_user_policy(UserName=name, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_user_policy(UserName=name, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))
    key = iam.create_access_key(UserName=name)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_access_key(UserName=name, AccessKeyId=key_id), "NoSuchEntity"
    ))
    return arn, {"aws_access_key_id": key_id, "aws_secret_access_key": key["SecretAccessKey"]}


def _binding_role(ctx, iam) -> str:
    """A role the ACME service may assume for accounts registered through a binding."""
    name = ctx.unique_name("sim2real-xsvc-eabrole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-acme.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _active_endpoint(ctx, acm) -> str:
    arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=arn),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        status = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]["Status"]
        if status in ("ACTIVE", "FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"the ACME endpoint settled in status {status!r}, expected ACTIVE"
    return arn


def _binding(ctx, acm, endpoint_arn: str, role_arn: str) -> str:
    made = _after_grant_settles(lambda: acm.create_acme_external_account_binding(
        AcmeEndpointArn=endpoint_arn, RoleArn=role_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    arn = made["ExternalAccountBinding"]["AcmeExternalAccountBindingArn"]
    ctx.on_cleanup(_teardown(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=arn),
        "ResourceNotFoundException",
    ))
    return arn


def _pair(resp) -> tuple:
    return resp.get("KeyId"), resp.get("MacKey")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A user granted acm:GetAcmeExternalAccountBindingCredentials on one binding's ARN reads
    that binding's KeyId and MacKey again, identical on every call and to the owner's read; the
    same call on a sibling binding of the same endpoint is denied."""
    acm = ctx.client("acm")
    iam = ctx.client("iam")

    role_arn = _binding_role(ctx, iam)
    endpoint_arn = _active_endpoint(ctx, acm)
    granted = _binding(ctx, acm, endpoint_arn, role_arn)
    withheld = _binding(ctx, acm, endpoint_arn, role_arn)

    owner_granted = _pair(acm.get_acme_external_account_binding_credentials(
        AcmeExternalAccountBindingArn=granted))
    owner_withheld = _pair(acm.get_acme_external_account_binding_credentials(
        AcmeExternalAccountBindingArn=withheld))
    assert all(owner_granted) and all(owner_withheld), (
        f"credentials missing a member: KeyId/MacKey present {[bool(v) for v in owner_granted]} "
        f"and {[bool(v) for v in owner_withheld]}"
    )
    assert owner_granted[0] != owner_withheld[0] and owner_granted[1] != owner_withheld[1], (
        "two bindings of one endpoint share a KeyId or a MacKey"
    )

    _, creds = _principal(ctx, iam, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "acm:GetAcmeExternalAccountBindingCredentials",
            "Resource": granted,
        }],
    })
    as_user = ctx.client("acm", creds=creds)

    first = _pair(_after_grant_settles(lambda: as_user.get_acme_external_account_binding_credentials(
        AcmeExternalAccountBindingArn=granted)))
    again = _pair(as_user.get_acme_external_account_binding_credentials(
        AcmeExternalAccountBindingArn=granted))
    assert first == owner_granted, (
        f"the granted user's read differs from the owner's: KeyId equal {first[0] == owner_granted[0]}, "
        f"MacKey equal {first[1] == owner_granted[1]}"
    )
    assert again == first, (
        f"a repeated read changed the credentials: KeyId equal {again[0] == first[0]}, "
        f"MacKey equal {again[1] == first[1]}"
    )

    got = _refusal(lambda: as_user.get_acme_external_account_binding_credentials(
        AcmeExternalAccountBindingArn=withheld))
    action = "acm:GetAcmeExternalAccountBindingCredentials"
    code, message = got
    assert code == "AccessDeniedException", (
        f"reading the sibling's credentials answered {code!r}, expected AccessDeniedException"
    )
    tail = f"because no identity-based policy allows the {action} action"
    assert message.startswith("User: ") and message.endswith(tail), (
        f"reading the sibling's credentials was refused with {message!r}, "
        f"expected 'User: <caller>' through {tail!r}"
    )
    assert f"is not authorized to perform: {action} on resource: " in message, (
        "reading the sibling's credentials was refused with a message "
        f"not naming {action}: {message!r}"
    )

    still = _pair(acm.get_acme_external_account_binding_credentials(
        AcmeExternalAccountBindingArn=withheld))
    assert still == owner_withheld, "the sibling binding's credentials changed after the denied read"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
