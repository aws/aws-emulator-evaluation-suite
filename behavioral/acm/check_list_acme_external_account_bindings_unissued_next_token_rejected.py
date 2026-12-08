"""list-acme-external-account-bindings-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-acme-external-account-bindings-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["acm"]

_ENDPOINT_ARN = re.compile(r"^arn:aws[a-z-]*:acm:[a-z0-9-]+:\d{12}:acme-endpoint/[A-Za-z0-9-]+$")
_EAB_SUFFIX = re.compile(r"^/acme-external-account-binding/[A-Za-z0-9-]+$")
_ROLE_ARN = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/.+$")
# Base64 text of the shape a page token takes, but never handed out by the service.
_UNISSUED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2UtdG9rZW4="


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _drop_endpoint(acm, arn: str) -> None:
    """Delete the endpoint, then poll Describe until it reports not-found."""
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
    raise AssertionError("ACME endpoint still describable 120 s after DeleteAcmeEndpoint")


def _active_endpoint(ctx, acm) -> str:
    arn = acm.create_acme_endpoint(
        AuthorizationBehavior="PRE_APPROVED",
        CertificateAuthority={"PublicCertificateAuthority": {}},
        Contact="NOT_REQUIRED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AcmeEndpointArn"]
    ctx.on_cleanup(lambda a=arn: _drop_endpoint(acm, a))
    assert _ENDPOINT_ARN.match(arn), f"endpoint ARN has an unexpected shape: {arn!r}"
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        status = acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"]["Status"]
        if status == "ACTIVE":
            return arn
        if status == "FAILED":
            raise AssertionError("ACME endpoint went FAILED rather than ACTIVE")
        time.sleep(2)
    raise AssertionError("ACME endpoint not ACTIVE after 180 s")


def _assumable_role(ctx, iam) -> str:
    """A role trusted by the ACME service principal, carrying one inline issuing permission."""
    name = ctx.unique_name("sim2real-eabtok-")[:64]
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "acm-acme.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_ARN.match(arn), f"role ARN has an unexpected shape: {arn!r}"
    iam.put_role_policy(
        RoleName=name,
        PolicyName="request-certificate",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "acm:RequestCertificate", "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="request-certificate"),
        "NoSuchEntity",
    ))
    return arn


def _binding(ctx, acm, endpoint_arn: str, role_arn: str) -> str:
    """Create a binding; an AccessDenied while the fresh role propagates is retried with backoff."""
    pause = 1.0
    for attempt in range(10):
        try:
            arn = acm.create_acme_external_account_binding(
                AcmeEndpointArn=endpoint_arn,
                RoleArn=role_arn,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ExternalAccountBinding"]["AcmeExternalAccountBindingArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
            continue
        ctx.on_cleanup(_teardown(
            lambda a=arn: acm.delete_acme_external_account_binding(AcmeExternalAccountBindingArn=a),
            "ResourceNotFoundException",
        ))
        assert arn.startswith(endpoint_arn) and _EAB_SUFFIX.match(arn[len(endpoint_arn):]), (
            f"binding ARN is not under its endpoint: {arn!r}"
        )
        return arn
    raise AssertionError("unreachable: the create loop returns or raises")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListAcmeExternalAccountBindings refuses a NextToken it never issued with ValidationException,
    while the token its own first page returned resumes the listing at the binding not yet seen.

    Reference: https://docs.aws.amazon.com/acm/latest/APIReference/API_ListAcmeExternalAccountBindings.html
    """
    acm = ctx.client("acm")
    iam = ctx.client("iam")
    endpoint_arn = _active_endpoint(ctx, acm)
    role_arn = _assumable_role(ctx, iam)
    created = {_binding(ctx, acm, endpoint_arn, role_arn) for _ in range(2)}

    deadline = time.monotonic() + 60
    while True:
        first = acm.list_acme_external_account_bindings(AcmeEndpointArn=endpoint_arn, MaxResults=1)
        token = first.get("NextToken")
        if token or time.monotonic() > deadline:
            break
        time.sleep(2)
    first_arns = [b["AcmeExternalAccountBindingArn"] for b in first["ExternalAccountBindings"]]
    assert token, f"two bindings at MaxResults=1 gave no NextToken; first page held {len(first_arns)}"
    assert len(first_arns) == 1 and first_arns[0] in created, (
        f"first page must hold one created binding; it held {len(first_arns)}"
    )

    code, message = _refusal(lambda: acm.list_acme_external_account_bindings(
        AcmeEndpointArn=endpoint_arn, MaxResults=1, NextToken=_UNISSUED_TOKEN
    ))
    # The service reads the token's first two bytes as its schema version and names it.
    schema = int.from_bytes(base64.b64decode(_UNISSUED_TOKEN)[:2], "big")
    expected = (
        "ValidationException",
        "Pagination token exception in operation 'ListAcmeExternalAccountBindings': "
        f"invalid payload wrapping schema {schema}",
    )
    assert (code, message) == expected, (
        f"an unissued NextToken was answered {code!r} / {message!r}"
    )

    resumed = acm.list_acme_external_account_bindings(
        AcmeEndpointArn=endpoint_arn, MaxResults=1, NextToken=token
    )
    resumed_arns = [b["AcmeExternalAccountBindingArn"] for b in resumed["ExternalAccountBindings"]]
    assert resumed_arns == sorted(created - set(first_arns)), (
        f"the issued token resumed with {len(resumed_arns)} binding(s); expected the one other "
        f"created binding, matched={set(resumed_arns) == created - set(first_arns)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
