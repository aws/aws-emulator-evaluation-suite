"""eab-role-trust-requiring-source-identity-without-if-exists-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eab-role-trust-requiring-source-identity-without-if-exists-rejected"
GROUP = "overly-permissive"
SERVICES = ["acm", "iam"]

_ENDPOINT_WAIT_S = 300
_ACTIONS = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
_ACME_IDENTITIES = "acm-acme-*"
_ISSUE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["acm:RequestCertificate"], "Resource": "*"}],
}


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


def _trust(operator):
    """A trust for the ACME principal whose sts:SourceIdentity condition uses ``operator``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "acm-acme.amazonaws.com"},
                       "Action": _ACTIONS,
                       "Condition": {operator: {"sts:SourceIdentity": _ACME_IDENTITIES}}}],
    })


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _active_endpoint(ctx, acm):
    arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=arn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+",
                        arn), (
        f"CreateAcmeEndpoint must return an acme-endpoint ARN of this account and Region; got {arn!r}"
    )
    budget_s = min(_ENDPOINT_WAIT_S, max(30.0, (ctx.time_left() or _ENDPOINT_WAIT_S) - 150))
    end = time.monotonic() + budget_s
    while True:
        endpoint = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
        if endpoint["Status"] in ("ACTIVE", "FAILED"):
            break
        assert time.monotonic() < end, f"endpoint still {endpoint['Status']!r} after {budget_s}s"
        time.sleep(2)
    assert endpoint["Status"] == "ACTIVE", f"endpoint ended FAILED: {endpoint.get('FailureReason')!r}"
    return arn


def _role(ctx, iam, label, operator):
    name = ctx.unique_name(f"sim2real-xsvc-trust{label}-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_trust(operator),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="issue", PolicyDocument=json.dumps(_ISSUE_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="issue"),
                             "NoSuchEntity"))
    return name, arn


def _create_binding(ctx, acm, endpoint_arn, role_arn, *, attempts):
    """Create a binding, waiting out IAM propagation of the role's trust policy."""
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
            lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=arn),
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
    """A binding's role trust may limit ACM's source identities with StringLikeIfExists acm-acme-*,
    but the same condition as a plain StringLike is refused when ACM verifies the role, and
    rewriting it to StringLikeIfExists makes the identical binding succeed.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/security-iam-acme.html
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    endpoint_arn = _active_endpoint(ctx, acm)
    _, if_exists_arn = _role(ctx, iam, "ifexists", "StringLikeIfExists")
    strict_name, strict_arn = _role(ctx, iam, "strict", "StringLike")

    # Positive control first: its propagation wait also covers the second fresh role.
    control = _create_binding(ctx, acm, endpoint_arn, if_exists_arn, attempts=10)
    assert control["RoleArn"] == if_exists_arn, f"control binding names {control['RoleArn']!r}"

    code, message = _refusal(lambda: acm.create_acme_external_account_binding(
        AcmeEndpointArn=endpoint_arn, RoleArn=strict_arn, Tags=[{"Key": "sim2real", "Value": CHECK}]))
    expected = (
        f"Unable to assume role for {strict_arn}. Verify that the role exists and its trust policy "
        "grants acm-acme.amazonaws.com access to sts:AssumeRole, sts:SetSourceIdentity, and "
        "sts:TagSession."
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"a trust requiring sts:SourceIdentity without IfExists must be refused as "
        f"AccessDeniedException {expected!r}; got {code!r} {message!r}"
    )
    assert _binding_roles(acm, endpoint_arn) == [if_exists_arn], (
        f"the refused binding must not exist; the endpoint's bindings name {_binding_roles(acm, endpoint_arn)!r}"
    )

    iam.update_assume_role_policy(RoleName=strict_name, PolicyDocument=_trust("StringLikeIfExists"))
    restored = _create_binding(ctx, acm, endpoint_arn, strict_arn, attempts=10)
    assert restored["RoleArn"] == strict_arn, f"restored binding names {restored['RoleArn']!r}"
    assert _binding_roles(acm, endpoint_arn) == sorted([if_exists_arn, strict_arn]), (
        f"after the restore both roles must hold a binding; got {_binding_roles(acm, endpoint_arn)!r}"
    )
    condition = iam.get_role(RoleName=strict_name)["Role"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
    assert condition == {"StringLikeIfExists": {"sts:SourceIdentity": _ACME_IDENTITIES}}, (
        f"the restored trust must hold the IfExists condition; IAM holds {condition!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
