"""stage-client-certificate-acm-without-client-auth-eku-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "stage-client-certificate-acm-without-client-auth-eku-rejected"
GROUP = "client-certificates"
SERVICES = ["apigateway"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _leaf(common_name: str, usages: list) -> tuple[bytes, bytes]:
    """A self-signed RSA 2048 leaf with digitalSignature key usage and the given EKU purposes."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=7))
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage(usages), critical=False)
    )
    cert = builder.sign(key, hashes.SHA256())
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM,
                              serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def _retry_throttle(fn, attempts: int = 8):
    """Retry ``fn`` only on the per-account TooManyRequestsException, with backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 2 ** attempt))


def _drop_certificate(acm, arn: str) -> None:
    """Delete an imported certificate, backing off while a stage still references it."""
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
            time.sleep(min(8.0, 2 ** attempt))


def _drop_api(ag, api_id: str) -> None:
    try:
        _retry_throttle(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStage refuses an ACM certificate whose extended key usage omits clientAuth, leaving the
    stage without one, while the same certificate shape carrying clientAuth is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")
    label = ctx.unique_name("sim2real-eku-")

    arns = {}
    for kind, usages in (("server", [ExtendedKeyUsageOID.SERVER_AUTH]),
                         ("client", [ExtendedKeyUsageOID.CLIENT_AUTH])):
        body, key = _leaf(f"{label}-{kind}.example.com", usages)
        arn = acm.import_certificate(Certificate=body, PrivateKey=key,
                                     Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
        ctx.on_cleanup(lambda a=arn: _drop_certificate(acm, a))
        arns[kind] = arn

    api_id = ag.create_rest_api(name=label, endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    stage = "prod"
    _retry_throttle(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))

    def attach(arn):
        return _retry_throttle(lambda: ag.update_stage(
            restApiId=api_id, stageName=stage,
            patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": arn}]))

    got = _refusal(lambda: attach(arns["server"]))
    want = ("BadRequestException",
            "ACM certificate Extended Key Usage must include clientAuth when present, but found "
            "[{Name: TLS_WEB_SERVER_AUTHENTICATION,OID: 1.3.6.1.5.5.7.3.1}].")
    assert got == want, f"serverAuth-only EKU gave {got!r}"
    after = ag.get_stage(restApiId=api_id, stageName=stage)
    assert not after.get("clientCertificateId"), (
        f"the refused update still left clientCertificateId {after.get('clientCertificateId')!r}"
    )

    accepted = attach(arns["client"])
    assert accepted.get("clientCertificateId") == arns["client"], (
        f"the clientAuth neighbour was answered with {accepted.get('clientCertificateId')!r}"
    )
    assert ag.get_stage(restApiId=api_id, stageName=stage).get("clientCertificateId") == \
        arns["client"], "GetStage did not report the accepted clientAuth certificate"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
