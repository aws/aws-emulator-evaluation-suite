"""stage-client-certificate-takes-acm-arn-outside-client-certificate-apis."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "stage-client-certificate-takes-acm-arn-outside-client-certificate-apis"
GROUP = "client-certificates"
SERVICES = ["apigateway"]


def _err(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _client_auth_pem(common_name: str) -> tuple[bytes, bytes]:
    """A self-signed RSA 2048 leaf whose key usage and EKU allow TLS client authentication."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.TraditionalOpenSSL,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _throttled(fn, attempts: int = 8):
    """Call ``fn``, retrying only the control plane's per-account TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 1.0 * 2 ** attempt))


def _delete_cert_when_released(acm, arn: str) -> None:
    """Delete the certificate, waiting with backoff while a stage association still holds it."""
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(8.0, 1.0 * 2 ** attempt))


def _delete_api(ag, api_id: str) -> None:
    try:
        _throttled(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A stage's clientCertificateId takes an imported ACM certificate ARN: GetStage returns it, the
    client certificate APIs answer NotFound for it, and ACM refuses deletion until it is detached.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")

    cert_pem, key_pem = _client_auth_pem(ctx.unique_name("sim2real-mtls-") + ".example.com")
    cert_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
    ctx.on_cleanup(lambda a=cert_arn: _delete_cert_when_released(acm, a))

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-acmcc-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                                statusCode="200")
    stage = "live"
    _throttled(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))

    updated = _throttled(lambda: ag.update_stage(
        restApiId=api_id, stageName=stage,
        patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": cert_arn}]))
    assert updated.get("clientCertificateId") == cert_arn, (
        f"UpdateStage answered clientCertificateId {updated.get('clientCertificateId')!r}, "
        f"expected the ACM certificate ARN it was given"
    )
    read = ag.get_stage(restApiId=api_id, stageName=stage)
    assert read.get("clientCertificateId") == cert_arn, (
        f"GetStage reported clientCertificateId {read.get('clientCertificateId')!r}, "
        f"expected the ACM certificate ARN"
    )

    code, msg = _err(lambda: ag.get_client_certificate(clientCertificateId=cert_arn))
    assert (code, msg) == ("NotFoundException", "Invalid client certificate id specified"), (
        f"GetClientCertificate on the ACM ARN gave {code!r}: {msg!r}"
    )
    listed = [c.get("clientCertificateId")
              for page in ag.get_paginator("get_client_certificates").paginate()
              for c in page.get("items", [])]
    assert cert_arn not in listed, "GetClientCertificates listed the ACM certificate ARN"

    code, msg = _err(lambda: acm.delete_certificate(CertificateArn=cert_arn))
    assert code == "ResourceInUseException" and cert_arn in msg, (
        f"deleting the attached ACM certificate gave {code!r} with a message that "
        f"{'names' if cert_arn in msg else 'does not name'} the certificate ARN"
    )

    _throttled(lambda: ag.update_stage(
        restApiId=api_id, stageName=stage,
        patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": ""}]))
    cleared = ag.get_stage(restApiId=api_id, stageName=stage)
    assert not cleared.get("clientCertificateId"), (
        f"GetStage still reported clientCertificateId {cleared.get('clientCertificateId')!r} "
        f"after it was cleared"
    )
    _delete_cert_when_released(acm, cert_arn)
    code, msg = _err(lambda: acm.describe_certificate(CertificateArn=cert_arn))
    assert code == "ResourceNotFoundException" and cert_arn in msg, (
        f"DescribeCertificate after the detached certificate was deleted gave {code!r} with a "
        f"message that {'names' if cert_arn in msg else 'does not name'} the certificate ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
