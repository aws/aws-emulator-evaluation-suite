"""acme-external-account-binding-same-token-replay-returns-the-first-binding."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "acme-external-account-binding-same-token-replay-returns-the-first-binding"
GROUP = "idempotency"
SERVICES = ["acm"]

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
_SAME = ("AcmeExternalAccountBindingArn", "AcmeEndpointArn", "RoleArn", "ExpiresAt")
_STORED = _SAME + ("CreatedAt", "UpdatedAt")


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


def _issuing_role(ctx) -> str:
    """A role the ACME service may assume, allowed only to request certificates."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-acme-idem-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="issue", PolicyDocument=json.dumps(_ISSUE))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="issue"), "NoSuchEntity"))
    return arn


def _create(acm, endpoint: str, role: str, token: str, label: str) -> dict:
    """CreateAcmeExternalAccountBinding with a fixed token, waiting out IAM propagation of the role."""
    delay = 2.0
    for attempt in range(8):
        try:
            return acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint, RoleArn=role, IdempotencyToken=token,
                Expiration={"Value": 2, "Type": "HOURS"},
                Tags=[{"Key": "sim2real", "Value": label}],
            )["ExternalAccountBinding"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _bindings(acm, endpoint: str) -> list[str]:
    """Every binding ARN listed under ``endpoint``, across pages."""
    arns: list[str] = []
    token = None
    for _ in range(100):
        kwargs = {"AcmeEndpointArn": endpoint, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = acm.list_acme_external_account_bindings(**kwargs)
        arns.extend(b["AcmeExternalAccountBindingArn"] for b in resp["ExternalAccountBindings"])
        token = resp.get("NextToken")
        if not token:
            return arns
    raise AssertionError("ListAcmeExternalAccountBindings kept returning a NextToken after 100 pages")


def _listing_settles(ctx, acm, endpoint: str, want: set[str]) -> list[str]:
    left = ctx.time_left()
    deadline = time.monotonic() + (min(left - 60, 120) if left else 120)
    while True:
        seen = _bindings(acm, endpoint)
        if set(seen) == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint listed {len(seen)} binding(s), never exactly the {len(want)} expected")
        time.sleep(2)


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
    """Repeating CreateAcmeExternalAccountBinding with the same IdempotencyToken and parameters names
    the first binding (ARN, endpoint, role, ExpiresAt), matches the stored record and adds no
    binding; a new token adds one.
    """
    acm = ctx.client("acm")
    endpoint = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_prime256v1"]}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": ctx.unique_name("sim2real-acme-idem-")}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(_teardown(lambda: acm.delete_acme_endpoint(AcmeEndpointArn=endpoint), "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:acme-endpoint/[a-zA-Z0-9-]+", endpoint
    ), f"CreateAcmeEndpoint returned an ARN of unexpected shape: {endpoint!r}"
    _await_active(ctx, acm, endpoint)
    role = _issuing_role(ctx)
    label = ctx.unique_name("sim2real-acme-idem-")
    token = str(uuid.uuid4())

    first = _create(acm, endpoint, role, token, label)
    first_arn = first["AcmeExternalAccountBindingArn"]
    ctx.on_cleanup(_teardown(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=first_arn),
        "ResourceNotFoundException",
    ))
    nested = re.compile(re.escape(endpoint) + r"/acme-external-account-binding/[a-zA-Z0-9-]+")
    assert nested.fullmatch(first_arn), f"the binding ARN is not nested under its endpoint: {first_arn!r}"
    initial = _listing_settles(ctx, acm, endpoint, {first_arn})
    assert initial == [first_arn], f"the new endpoint lists {len(initial)} entries for one binding"

    replay = _create(acm, endpoint, role, token, label)
    ctx.on_cleanup(_teardown(
        lambda a=replay["AcmeExternalAccountBindingArn"]: acm.delete_acme_external_account_binding(
            AcmeExternalAccountBindingArn=a),
        "ResourceNotFoundException",
    ))
    changed = {k: (first.get(k), replay.get(k)) for k in _SAME if first.get(k) != replay.get(k)}
    assert not changed, f"the replay differed from the first create in (first, replay)={changed!r}"

    described = acm.describe_acme_external_account_binding(
        AcmeExternalAccountBindingArn=first_arn
    )["ExternalAccountBinding"]
    drift = {k: (replay.get(k), described.get(k)) for k in _STORED if replay.get(k) != described.get(k)}
    assert not drift, f"the replay differs from the stored binding in (replay, describe)={drift!r}"
    listed = _bindings(acm, endpoint)
    assert listed == [first_arn], f"after the replay the endpoint lists {len(listed)} binding(s), expected only the first"

    fresh = _create(acm, endpoint, role, str(uuid.uuid4()), label)
    fresh_arn = fresh["AcmeExternalAccountBindingArn"]
    ctx.on_cleanup(_teardown(
        lambda: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=fresh_arn),
        "ResourceNotFoundException",
    ))
    assert nested.fullmatch(fresh_arn), f"the second binding ARN is not nested under its endpoint: {fresh_arn!r}"
    assert fresh_arn != first_arn, "a new IdempotencyToken with the same parameters returned the first binding"
    final = _listing_settles(ctx, acm, endpoint, {first_arn, fresh_arn})
    assert sorted(final) == sorted({first_arn, fresh_arn}), f"the endpoint lists {len(final)} bindings, expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
