"""list-acme-external-account-bindings-single-item-pages-cover-full-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-acme-external-account-bindings-single-item-pages-cover-full-list"
GROUP = "pagination"
SERVICES = ["acm"]

_ENDPOINT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:acme-endpoint/[A-Za-z0-9-]+$")
_EAB_SUFFIX = re.compile(r"^/acme-external-account-binding/[A-Za-z0-9-]+$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+$")
_BINDINGS = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_endpoint(acm, arn: str) -> None:
    """Delete the endpoint and poll until Describe no longer finds it."""
    try:
        acm.delete_acme_endpoint(AcmeEndpointArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            acm.describe_acme_endpoint(AcmeEndpointArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("ACME endpoint was still describable 120 s after its delete")


def _new_endpoint(ctx, acm) -> str:
    arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(lambda a=arn: _remove_endpoint(acm, a))
    assert _ENDPOINT_ARN.match(arn), f"CreateAcmeEndpoint returned an ARN of unexpected shape: {arn!r}"
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]["Status"]
        if status == "ACTIVE":
            return arn
        if status == "FAILED":
            raise AssertionError("ACME endpoint reached FAILED instead of ACTIVE")
        time.sleep(2)
    raise AssertionError("ACME endpoint did not reach ACTIVE within 180 s")


def _binding_role(ctx, iam) -> str:
    """A role the ACME service may assume, with only the certificate actions it hands clients."""
    name = ctx.unique_name("sim2real-eabpage-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "acm-acme.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_ARN.match(arn), f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="issue-only",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["acm:RequestCertificate"], "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="issue-only"), "NoSuchEntity"
    ))
    return arn


def _new_binding(ctx, acm, endpoint_arn: str, role_arn: str) -> str:
    """Create one binding, retrying only while the new role is not yet assumable."""
    delay = 1.0
    for attempt in range(10):
        try:
            binding = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn,
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ExternalAccountBinding"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
            continue
        arn = binding["AcmeExternalAccountBindingArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=a),
            "ResourceNotFoundException",
        ))
        assert arn.startswith(endpoint_arn) and _EAB_SUFFIX.match(arn[len(endpoint_arn):]), (
            f"binding ARN is not nested under its endpoint: {arn!r}"
        )
        return arn
    raise AssertionError("unreachable: the binding loop either returns or raises")


def _walk(acm, endpoint_arn: str, page_size: int) -> list[list[str]]:
    """Every page of the endpoint's bindings at ``page_size``, as lists of ARNs."""
    pages: list[list[str]] = []
    token = None
    for _ in range(20):
        kwargs = {"AcmeEndpointArn": endpoint_arn, "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        page = acm.list_acme_external_account_bindings(**kwargs)
        pages.append([b["AcmeExternalAccountBindingArn"] for b in page["ExternalAccountBindings"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"pagination did not end within 20 pages; pages so far: {len(pages)}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAcmeExternalAccountBindings at MaxResults=1 returns pages of at most one binding whose
    concatenation holds each binding exactly once and equals the single-page list.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_ListAcmeExternalAccountBindings.html
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    endpoint_arn = _new_endpoint(ctx, acm)
    role_arn = _binding_role(ctx, iam)
    created = {_new_binding(ctx, acm, endpoint_arn, role_arn) for _ in range(_BINDINGS)}
    assert len(created) == _BINDINGS, f"expected {_BINDINGS} distinct bindings, got {len(created)}"

    deadline = time.monotonic() + 60
    while True:
        full_pages = _walk(acm, endpoint_arn, 100)
        full = [arn for page in full_pages for arn in page]
        if set(full) == created or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(full) == sorted(created), (
        f"the MaxResults=100 list holds {len(full)} binding(s), {len(set(full) & created)} of the "
        f"{_BINDINGS} created; it must hold exactly those"
    )

    small_pages = _walk(acm, endpoint_arn, 1)
    oversized = [len(p) for p in small_pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned page sizes {oversized!r}"
    joined = [arn for page in small_pages for arn in page]
    assert len(joined) == len(set(joined)), (
        f"a binding appeared on two pages: {len(joined)} entries, {len(set(joined))} distinct"
    )
    assert set(joined) == set(full), (
        f"single-item pages cover {len(set(joined) & set(full))} of the {len(full)} listed bindings "
        f"and add {len(set(joined) - set(full))} the full list lacks"
    )
    assert len(small_pages) >= _BINDINGS, (
        f"{_BINDINGS} bindings at MaxResults=1 came back in only {len(small_pages)} page(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
