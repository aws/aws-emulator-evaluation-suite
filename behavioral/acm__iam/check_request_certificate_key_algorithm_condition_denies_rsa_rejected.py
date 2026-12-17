"""request-certificate-key-algorithm-condition-denies-rsa-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-certificate-key-algorithm-condition-denies-rsa-rejected"
GROUP = "authorization"
SERVICES = ["acm", "iam"]

_SESSION = "acm-key-algorithm"
_POLICY = "acm-request-ec-only"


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


def _refusal(call):
    """The (code, message) a call is refused with; a call that succeeds raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _role_with_policy(ctx, policy: dict) -> tuple[str, str]:
    """A role this account may assume, carrying ``policy`` inline; returns (name, arn)."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-acmkey-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_POLICY, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=_POLICY), "NoSuchEntity")
    )
    return name, arn


def _acm_as(ctx, role_arn: str):
    """An ACM client signing as a session of ``role_arn``, retried while the new trust propagates."""
    sts = ctx.client("sts")
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    return ctx.client(
        "acm",
        creds={
            "aws_access_key_id": creds["AccessKeyId"],
            "aws_secret_access_key": creds["SecretAccessKey"],
            "aws_session_token": creds["SessionToken"],
        },
    )


def _request(acm, domain: str, algorithm: str) -> str:
    return acm.request_certificate(
        DomainName=domain,
        ValidationMethod="DNS",
        KeyAlgorithm=algorithm,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]


def _first_request(ctx, acm, domain: str, algorithm: str) -> str:
    """The first request as the role, retried while its inline policy propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return _request(acm, domain, algorithm)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _described_with_key(acm, arn: str, budget_s: float = 90.0) -> dict:
    """DescribeCertificate once the new certificate reports its key algorithm and domain."""
    deadline = time.monotonic() + budget_s
    while True:
        cert = acm.describe_certificate(CertificateArn=arn)["Certificate"]
        if "KeyAlgorithm" in cert and "DomainName" in cert:
            return cert
        if time.monotonic() > deadline:
            raise AssertionError(f"certificate never reported its key algorithm: {sorted(cert)!r}")
        time.sleep(2)


def _listed_domains(acm) -> dict:
    """Every certificate the account lists of either key type, as {arn: domain}."""
    found = {}
    pages = acm.get_paginator("list_certificates").paginate(
        Includes={"keyTypes": ["RSA_2048", "EC_prime256v1"]}
    )
    for page in pages:
        for summary in page["CertificateSummaryList"]:
            found[summary["CertificateArn"]] = summary["DomainName"]
    return found


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An identity policy allowing RequestCertificate only for acm:KeyAlgorithm EC_prime256v1 lets
    the role request an ECDSA certificate and refuses the same request for RSA_2048, creating none.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-conditions.html
    """
    admin = ctx.client("acm")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "acm:RequestCertificate",
                "Resource": "*",
                "Condition": {"StringEquals": {"acm:KeyAlgorithm": "EC_prime256v1"}},
            },
            # Tags on the request are authorized as a separate action that carries no key algorithm.
            {"Effect": "Allow", "Action": "acm:AddTagsToCertificate", "Resource": "*"},
        ],
    }
    role_name, role_arn = _role_with_policy(ctx, policy)
    acm = _acm_as(ctx, role_arn)

    allowed_domain = f"{ctx.unique_name('ec')}.example.com"
    denied_domain = f"{ctx.unique_name('rsa')}.example.com"

    # Positive control: the algorithm the condition names is requested as the role.
    ec_arn = _first_request(ctx, acm, allowed_domain, "EC_prime256v1")
    ctx.on_cleanup(
        _teardown(lambda: admin.delete_certificate(CertificateArn=ec_arn), "ResourceNotFoundException")
    )
    described = _described_with_key(admin, ec_arn)
    # DescribeCertificate spells the algorithm with a hyphen, unlike the request's enum value.
    assert described["KeyAlgorithm"] == "EC-prime256v1", (
        f"the allowed request should hold an EC-prime256v1 key, got {described['KeyAlgorithm']!r}"
    )
    assert described["DomainName"] == allowed_domain, (
        f"expected the allowed certificate for {allowed_domain!r}, got {described['DomainName']!r}"
    )

    # The one break: the same request for an RSA key the condition does not allow.
    code, message = _refusal(lambda: _request(acm, denied_domain, "RSA_2048"))
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/{_SESSION} is not authorized "
        f"to perform: acm:RequestCertificate on resource: arn:aws:acm:{ctx.region}:{ctx.account}:"
        "certificate/* because no identity-based policy allows the acm:RequestCertificate action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}, got {code!r} {message!r}"
    )

    listed = _listed_domains(admin)
    assert listed.get(ec_arn) == allowed_domain, (
        f"the allowed certificate should be listed for {allowed_domain!r}, got {listed.get(ec_arn)!r}"
    )
    stray = sorted(arn for arn, domain in listed.items() if domain == denied_domain)
    for arn in stray:
        ctx.on_cleanup(
            _teardown(lambda a=arn: admin.delete_certificate(CertificateArn=a), "ResourceNotFoundException")
        )
    assert not stray, f"the refused request still created {len(stray)} certificate(s) for its domain"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
