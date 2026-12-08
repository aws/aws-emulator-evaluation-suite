"""acme-external-account-binding-list-item-matches-describe-after-revoke."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-external-account-binding-list-item-matches-describe-after-revoke"
GROUP = "consistency"
SERVICES = ["acm"]

_FIELDS = (
    "AcmeEndpointArn", "AcmeExternalAccountBindingArn", "CreatedAt", "ExpiresAt",
    "LastUsedAt", "RevokedAt", "RoleArn", "UpdatedAt",
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "acm-acme.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        "Condition": {"StringLikeIfExists": {"sts:SourceIdentity": "acm-acme-*"}},
    }],
}
_ISSUE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["acm:RequestCertificate"], "Resource": "*"}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (min(left - 60, cap) if left else cap)


def _issuing_role(ctx) -> str:
    """A role the ACME service may assume, allowed only to request certificates."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-acme-eab-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="issue", PolicyDocument=json.dumps(_ISSUE))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="issue"), "NoSuchEntity"))
    return arn


def _bind(ctx, acm, endpoint: str, role: str) -> dict:
    """Create a one-day binding, retrying only while the new role is not yet visible to ACM."""
    delay = 2.0
    for attempt in range(8):
        try:
            return acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint, RoleArn=role,
                Expiration={"Value": 1, "Type": "DAYS"},
                Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-eab-")}],
            )["ExternalAccountBinding"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _listed(acm, endpoint: str, arn: str) -> dict | None:
    """The ListAcmeExternalAccountBindings item for ``arn`` across every page, or None."""
    token = None
    for _ in range(100):
        kwargs = {"AcmeEndpointArn": endpoint, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = acm.list_acme_external_account_bindings(**kwargs)
        for item in resp["ExternalAccountBindings"]:
            if item["AcmeExternalAccountBindingArn"] == arn:
                return item
        token = resp.get("NextToken")
        if not token:
            return None
    raise AssertionError("ListAcmeExternalAccountBindings kept returning a NextToken after 100 pages")


def _await_active(ctx, acm, arn: str) -> None:
    """Poll the endpoint until it is ACTIVE; FAILED stops the wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 300) if left else 300)
    while True:
        ep = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]
        if ep["Status"] == "ACTIVE":
            return
        if ep["Status"] == "FAILED":
            raise AssertionError(f"the endpoint reached FAILED: {ep.get('FailureReason')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint stayed {ep['Status']!r} and never reached ACTIVE")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """After a binding is revoked, its ListAcmeExternalAccountBindings item and
    DescribeAcmeExternalAccountBinding agree on every field, RevokedAt and a one-day ExpiresAt included.
    """
    acm = ctx.client("acm")
    endpoint = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-eabrel-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+", endpoint
    ), f"CreateAcmeEndpoint returned an ARN of unexpected shape: {endpoint!r}"
    _await_active(ctx, acm, endpoint)
    role = _issuing_role(ctx)

    binding = _bind(ctx, acm, endpoint, role)
    arn = binding["AcmeExternalAccountBindingArn"]
    ctx.on_cleanup(_teardown(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=arn),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(re.escape(endpoint) + r"/acme-external-account-binding/[a-zA-Z0-9-]+", arn), (
        f"the binding ARN is not nested under its endpoint: {arn!r}"
    )
    created = acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=arn
    )["ExternalAccountBinding"]
    lifetime = (created["ExpiresAt"] - created["CreatedAt"]).total_seconds()
    assert abs(lifetime - 86400) <= 60, f"a one-day binding expires {lifetime!r} s after creation"
    assert created["ExpiresAt"] == binding["ExpiresAt"], (
        f"Describe reports ExpiresAt {created['ExpiresAt']!r}, the create returned {binding['ExpiresAt']!r}"
    )
    assert "RevokedAt" not in created, f"a binding not yet revoked reports RevokedAt {created['RevokedAt']!r}"

    acm.revoke_acme_external_account_binding(AcmeExternalAccountBindingArn=arn)

    deadline = _deadline(ctx, 120)
    while True:
        described = acm.describe_acme_external_account_binding(
            AcmeExternalAccountBindingArn=arn
        )["ExternalAccountBinding"]
        listed = _listed(acm, endpoint, arn)
        revoked = "RevokedAt" in described and listed is not None and "RevokedAt" in listed
        if revoked and all(listed.get(f) == described.get(f) for f in _FIELDS):
            break
        if time.monotonic() > deadline:
            diff = {f: (listed.get(f), described.get(f)) for f in _FIELDS
                    if listed is not None and listed.get(f) != described.get(f)}
            raise AssertionError(
                f"after revoke, List and Describe never agreed with RevokedAt set; listed={listed is not None}, "
                f"differing fields (list, describe)={diff!r}"
            )
        time.sleep(2)

    assert listed["RoleArn"] == role, "the listed binding names a role other than the one it was created with"
    assert listed["AcmeEndpointArn"] == endpoint, "the listed binding names an endpoint other than its parent"
    assert listed["CreatedAt"] == created["CreatedAt"], (
        f"CreatedAt moved on revoke: {created['CreatedAt']!r} -> {listed['CreatedAt']!r}"
    )
    assert listed["ExpiresAt"] == created["ExpiresAt"], (
        f"ExpiresAt moved on revoke: {created['ExpiresAt']!r} -> {listed['ExpiresAt']!r}"
    )
    assert created["CreatedAt"] <= listed["RevokedAt"] < listed["ExpiresAt"], (
        f"RevokedAt {listed['RevokedAt']!r} is not between CreatedAt and ExpiresAt"
    )
    assert "LastUsedAt" not in listed, f"a binding no client used lists LastUsedAt {listed['LastUsedAt']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
