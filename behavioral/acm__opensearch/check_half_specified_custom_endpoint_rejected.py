"""half-specified-custom-endpoint-rejected."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "half-specified-custom-endpoint-rejected"
GROUP = "custom-endpoint-validation"
SERVICES = ["acm", "opensearch"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """A custom endpoint with no hostname or certificate, or a certificate ARN not in the account,
    fails with ValidationException and creates no domain; the full request is accepted with
    TLSSecurityPolicy defaulting to Policy-Min-TLS-1-2-2019-07."""
    tok = ctx.unique_name("sim2real-ce-")
    alb_dns = f"internal-{tok}-1234567890.{ctx.region}.elb.example.com"
    cert = _import_cert(ctx, alb_dns)
    missing_cert = cert[:-12] + ("0" * 12 if not cert.endswith("0" * 12) else "1" * 12)
    refusals: dict = {}
    expected: dict = {}
    for label, epo in (
            ("enabled with no endpoint", {"EnforceHTTPS": True, "CustomEndpointEnabled": True}),
            ("endpoint with no certificate", {"EnforceHTTPS": True, "CustomEndpointEnabled": True,
                                              "CustomEndpoint": alb_dns}),
            ("certificate not in the account", {"EnforceHTTPS": True, "CustomEndpointEnabled": True,
                                                "CustomEndpoint": alb_dns,
                                                "CustomEndpointCertificateArn": missing_cert})):
        req = _base_request(tok)
        req["DomainEndpointOptions"] = epo
        code, message = _create_domain(ctx, req)
        refusals[label] = (code, message)
        expected[label] = (
            "ValidationException",
            _EXPECTED_MESSAGES[label].format(endpoint=alb_dns, cert=missing_cert),
        )
        assert _absent(ctx, tok) == ("ResourceNotFoundException", f"Domain not found: {tok}"), (
            f"{label}: the refusal must leave no domain"
        )
    assert refusals == expected, (
        f"each half-specified endpoint must be refused with its exact ValidationException: "
        f"expected {expected!r}, got {refusals!r}"
    )

    req = _base_request(tok)
    req["DomainEndpointOptions"] = {"EnforceHTTPS": True, "CustomEndpointEnabled": True,
                                    "CustomEndpoint": alb_dns, "CustomEndpointCertificateArn": cert}
    code, status = _create_domain(ctx, req)
    assert code == "OK", f"the complete custom endpoint should be accepted, got {code!r}: {status!r}"
    epo = status["DomainEndpointOptions"]
    assert (epo.get("CustomEndpoint"), epo.get("TLSSecurityPolicy")) == (alb_dns, "Policy-Min-TLS-1-2-2019-07"), (
        f"the accepted domain reads {epo!r}"
    )
    assert _delete_domain_and_wait(ctx, tok) == ("ResourceNotFoundException", f"Domain not found: {tok}"), (
        f"domain {tok} should be gone within {_DOMAIN_DELETE_DEADLINE_S}s of DeleteDomain"
    )


_THROTTLE_CODES = ("ThrottlingException", "TooManyRequestsException")
#: Ceiling for a just-created domain's DeleteDomain to finish (measured ~260 s); never asserted.
_DOMAIN_DELETE_DEADLINE_S = 900


def _base_request(domain: str) -> dict:
    """A minimal public domain request: OpenSearch 2.11, one t3.small node, gp3."""
    return {"DomainName": domain, "EngineVersion": "OpenSearch_2.11",
            "ClusterConfig": {"InstanceType": "t3.small.search", "InstanceCount": 1},
            "EBSOptions": {"EBSEnabled": True, "VolumeType": "gp3", "VolumeSize": 10},
            "NodeToNodeEncryptionOptions": {"Enabled": True},
            "EncryptionAtRestOptions": {"Enabled": True},
            "TagList": [{"Key": "sim2real", "Value": "api-and-observability"}]}


#: The exact refusal for each half-specified endpoint, built from the request's own values.
_EXPECTED_MESSAGES = {
    "enabled with no endpoint": ("Please provide both CustomEndpoint and "
                                 "CustomEndpointCertificateArn fields to create a custom endpoint."),
    "endpoint with no certificate": ("Please provide both CustomEndpoint and "
                                     "CustomEndpointCertificateArn fields to create a custom endpoint."),
    "certificate not in the account": "ACM Certificate {cert} not found in your account.",
}


def _create_domain(ctx, request: dict):
    """CreateDomain with a bounded retry on throttling and on the documented propagation refusal of
    a role created moments ago. Returns ("OK", DomainStatus) or (code, message). An accepted create
    registers the domain's delete AT ONCE, before anything is asserted about it."""
    from botocore.exceptions import ClientError

    osc = ctx.client("opensearch")
    deadline = time.monotonic() + min(180, ctx.time_left() or 180)
    while True:
        try:
            status = osc.create_domain(**request)["DomainStatus"]
        except ClientError as exc:
            err = exc.response["Error"]
            code, message = err["Code"], err.get("Message", "")
            retry = code in _THROTTLE_CODES or (
                code == "ValidationException" and "allowed to use the passed role" in message)
            if retry and time.monotonic() < deadline:
                time.sleep(2)
                continue
            return code, message
        name = request["DomainName"]
        ctx.on_cleanup(lambda: _delete_domain_quiet(ctx, name))
        return "OK", status


def _delete_domain_quiet(ctx, domain: str) -> None:
    """The failure-path net: one DeleteDomain call; only an already-gone domain is accepted."""
    from botocore.exceptions import ClientError

    try:
        ctx.client("opensearch").delete_domain(DomainName=domain)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise RuntimeError(f"opensearch domain {domain}: {exc}") from exc


def _delete_domain_and_wait(ctx, domain: str) -> tuple[str, str | None]:
    """In-body teardown of an accepted domain: delete it and poll DescribeDomain to
    ResourceNotFoundException. Returns the final (code, message) so the caller asserts it."""
    from botocore.exceptions import ClientError

    osc = ctx.client("opensearch")
    osc.delete_domain(DomainName=domain)
    deadline = time.monotonic() + min(_DOMAIN_DELETE_DEADLINE_S, ctx.time_left() or _DOMAIN_DELETE_DEADLINE_S)
    while True:
        try:
            osc.describe_domain(DomainName=domain)
        except ClientError as exc:
            err = exc.response["Error"]
            return err["Code"], err.get("Message")
        if time.monotonic() >= deadline:
            return "still-present", None
        time.sleep(2)


def _absent(ctx, domain: str) -> tuple[str, str | None]:
    """The (code, message) DescribeDomain raises for a domain that must not exist; a success
    fails the check."""
    from botocore.exceptions import ClientError

    try:
        result = ctx.client("opensearch").describe_domain(DomainName=domain)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _import_cert(ctx, dns_name: str) -> str:
    """A self-signed RSA-2048 leaf with SAN dns_name, imported into ACM with its delete registered.
    The key is generated in this process moments before import; it is not a credential."""
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sim2real-alb.internal")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
            .sign(key, hashes.SHA256()))
    acm = ctx.client("acm")
    arn = acm.import_certificate(
        Certificate=cert.public_bytes(serialization.Encoding.PEM),
        PrivateKey=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()),
        Tags=[{"Key": "sim2real", "Value": "api-and-observability"}])["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_cert(ctx, arn))
    return arn


def _delete_cert(ctx, arn: str) -> None:
    """Bounded retry while ACM still lists a just-released user of the certificate."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + 120
    while True:
        try:
            ctx.client("acm").delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or time.monotonic() >= deadline:
                raise RuntimeError(f"certificate {arn}: {code}") from exc
            time.sleep(10)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
