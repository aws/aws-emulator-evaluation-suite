"""request-certificate-larger-rsa-keys-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'request-certificate-larger-rsa-keys-rejected'
GROUP = 'key-algorithm'
SERVICES = ['acm']

# Every KeyAlgorithm value, so the listing shows certificates of any key type.
_ALL_KEY_TYPES = [
    "RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
    "EC_prime256v1", "EC_secp384r1", "EC_secp521r1",
]
_IMPORT_ONLY_RSA = ("RSA_3072", "RSA_4096")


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


def _refusal(fn, on_success):
    """``(code, message)`` of the refusal ``fn`` raises; a success is cleaned up and fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_success(result)
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _arns_for_domain(ctx, acm, domain: str) -> set:
    """ARNs of every certificate for ``domain``, across all key types, paged to the end."""
    found, token = set(), None
    while True:
        kwargs = {"Includes": {"keyTypes": _ALL_KEY_TYPES}, "MaxItems": 1000}
        if token:
            kwargs["NextToken"] = token
        page = acm.list_certificates(**kwargs)
        found |= {
            c["CertificateArn"] for c in page["CertificateSummaryList"]
            if c.get("DomainName") == domain
        }
        token = page.get("NextToken")
        if not token:
            return found
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError("ran out of time paging ListCertificates")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RequestCertificate refuses the import-only RSA_3072 and RSA_4096 keys with ValidationException
    and creates nothing, while the identical request with RSA_2048 issues an RSA-2048 certificate.

    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-characteristics.html
    """
    acm = ctx.client("acm")
    domain = ctx.unique_name("sim2real-rsa-").lower() + ".example.com"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    def request(algorithm: str):
        return acm.request_certificate(
            DomainName=domain, ValidationMethod="DNS", KeyAlgorithm=algorithm, Tags=tag,
        )

    control = request("RSA_2048")["CertificateArn"]
    ctx.on_cleanup(_teardown(lambda a=control: acm.delete_certificate(CertificateArn=a),
                             "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/[0-9a-f-]{{36}}", control
    ), f"control certificate ARN has an unexpected form: {control!r}"

    # AWS words the RSA_4096 refusal with the account id where the RSA_3072 one names the region.
    where = {"RSA_3072": ctx.region, "RSA_4096": ctx.account}
    for algorithm in _IMPORT_ONLY_RSA:
        code, message = _refusal(
            lambda a=algorithm: request(a),
            lambda r: ctx.on_cleanup(_teardown(
                lambda a=r["CertificateArn"]: acm.delete_certificate(CertificateArn=a),
                "ResourceNotFoundException")),
        )
        expected = (
            "ValidationException",
            f"Encryption Algorithm {algorithm} is not supported in {where[algorithm]} region",
        )
        assert (code, message) == expected, (
            f"KeyAlgorithm={algorithm} gave {(code, message)!r}, expected {expected!r}"
        )

    # The new certificate's details fill in a few seconds after the request returns.
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        detail = acm.describe_certificate(CertificateArn=control)["Certificate"]
        if "KeyAlgorithm" in detail and "DomainName" in detail:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control certificate never filled in its details: {detail!r}")
        time.sleep(2)
    assert detail["KeyAlgorithm"] == "RSA-2048", (
        f"control certificate reports KeyAlgorithm {detail['KeyAlgorithm']!r}, expected 'RSA-2048'"
    )
    assert detail["DomainName"] == domain, f"control certificate names {detail['DomainName']!r}"
    assert detail["Type"] == "AMAZON_ISSUED", f"control certificate has Type {detail['Type']!r}"

    # The domain lists exactly the control: neither refused key type left a certificate behind.
    deadline = time.monotonic() + min(120.0, max(10.0, (ctx.time_left() or 900.0) - 60))
    while True:
        listed = _arns_for_domain(ctx, acm, domain)
        if control in listed:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"control certificate never listed; {len(listed)} listed")
        time.sleep(2)
    assert listed == {control}, (
        f"{len(listed)} certificate(s) list for the domain, expected only the RSA_2048 control"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
