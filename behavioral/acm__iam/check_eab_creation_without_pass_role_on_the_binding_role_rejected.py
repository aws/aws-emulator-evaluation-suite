"""eab-creation-without-pass-role-on-the-binding-role-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eab-creation-without-pass-role-on-the-binding-role-rejected"
GROUP = "overly-permissive"
SERVICES = ["acm", "iam"]

_ENDPOINT_WAIT_S = 300
_ACME_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "acm-acme.amazonaws.com"},
                   "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]}],
})
_ADMIN_ACTIONS = [
    "acm:CreateAcmeExternalAccountBinding",
    "acm:DeleteAcmeExternalAccountBinding",
    "acm:ListAcmeExternalAccountBindings",
    "acm:TagResource",
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _admin_policy(pass_role_arn):
    """The PKI administrator's inline policy; ``pass_role_arn`` adds iam:PassRole on that role."""
    statements = [{"Effect": "Allow", "Action": _ADMIN_ACTIONS, "Resource": "*"}]
    if pass_role_arn:
        statements.append({"Effect": "Allow", "Action": "iam:PassRole", "Resource": pass_role_arn})
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _role(ctx, iam, label, trust, policy):
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"),
                             "NoSuchEntity"))
    return name, arn


def _assumed(ctx, sts, role_arn):
    """An acm client signing as a session of ``role_arn``, waiting out its propagation."""
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName="pki-admin")["Credentials"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 16))
            continue
        return ctx.client("acm", creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        })
    raise AssertionError("unreachable")


def _create(ctx, acm, endpoint_arn, role_arn, *, attempts):
    """Create a binding as ``acm``'s principal, retrying AccessDenied while policies propagate."""
    for attempt in range(attempts):
        try:
            eab = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn, RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ExternalAccountBinding"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 16))
            continue
        arn = eab["AcmeExternalAccountBindingArn"]
        ctx.on_cleanup(_teardown(
            lambda: ctx.client("acm").delete_acme_external_account_binding(
                AcmeExternalAccountBindingArn=arn),
            "ResourceNotFoundException"))
        assert re.fullmatch(rf"{re.escape(endpoint_arn)}/acme-external-account-binding/[a-zA-Z0-9-]+",
                            arn), (
            f"the binding ARN must sit under its endpoint's ARN; got {arn!r} for endpoint {endpoint_arn!r}"
        )
        return eab
    raise AssertionError("unreachable")


def _binding_roles(acm, endpoint_arn):
    roles, token = [], None
    while True:
        page = acm.list_acme_external_account_bindings(
            AcmeEndpointArn=endpoint_arn, **({"NextToken": token} if token else {}))
        roles += [b["RoleArn"] for b in page["ExternalAccountBindings"]]
        token = page.get("NextToken")
        if not token:
            return sorted(roles)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Creating an external account binding passes its role to the ACME service, so a caller
    allowed every ACME binding action but not iam:PassRole on that role is refused, and granting
    iam:PassRole on the role makes the identical request succeed.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/security-iam-acme.html
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    endpoint_arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint_arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+",
                        endpoint_arn), (
        f"CreateAcmeEndpoint must return an acme-endpoint ARN of this account and Region; got {endpoint_arn!r}"
    )

    issue_policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "acm:RequestCertificate", "Resource": "*"}]})
    _, binding_role = _role(ctx, iam, "eabrole", _ACME_TRUST, issue_policy)
    account_trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]})
    _, granted_arn = _role(ctx, iam, "pkipass", account_trust, _admin_policy(binding_role))
    denied_name, denied_arn = _role(ctx, iam, "pkinopass", account_trust, _admin_policy(None))

    budget_s = min(_ENDPOINT_WAIT_S, max(30.0, (ctx.time_left() or _ENDPOINT_WAIT_S) - 150))
    end = time.monotonic() + budget_s
    while True:
        status = acm.describe_acme_endpoint(AcmeEndpointArn=endpoint_arn)["AcmeEndpoint"]["Status"]
        if status in ("ACTIVE", "FAILED"):
            break
        assert time.monotonic() < end, f"endpoint still {status!r} after {budget_s}s"
        time.sleep(2)
    assert status == "ACTIVE", f"the ACME endpoint ended {status!r}"

    granted = _assumed(ctx, sts, granted_arn)
    denied = _assumed(ctx, sts, denied_arn)

    # Positive control first: its propagation wait also covers the other caller's fresh policy.
    control = _create(ctx, granted, endpoint_arn, binding_role, attempts=10)
    assert control["RoleArn"] == binding_role, f"control binding names {control['RoleArn']!r}"

    try:
        result = denied.create_acme_external_account_binding(
            AcmeEndpointArn=endpoint_arn, RoleArn=binding_role,
            Tags=[{"Key": "sim2real", "Value": CHECK}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"a caller without iam:PassRole must be refused; it created {result!r}")
    session = f"arn:aws:sts::{ctx.account}:assumed-role/{denied_name}/pki-admin"
    expected = (
        f"User: {session} is not authorized to perform: iam:PassRole on resource: {binding_role} "
        "because no identity-based policy allows the iam:PassRole action"
    )
    assert got == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}; got {got!r}"
    )
    assert _binding_roles(acm, endpoint_arn) == [binding_role], (
        f"the refused request must create no binding; the endpoint lists {_binding_roles(acm, endpoint_arn)!r}"
    )

    # Restore the one missing grant; the identical request then succeeds.
    iam.put_role_policy(RoleName=denied_name, PolicyName="inline",
                        PolicyDocument=_admin_policy(binding_role))
    restored = _create(ctx, denied, endpoint_arn, binding_role, attempts=10)
    assert restored["RoleArn"] == binding_role, f"restored binding names {restored['RoleArn']!r}"
    assert _binding_roles(acm, endpoint_arn) == [binding_role, binding_role], (
        f"after the grant the endpoint must hold two bindings of the role; got "
        f"{len(_binding_roles(acm, endpoint_arn))}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
