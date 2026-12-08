"""stage-client-certificate-acm-key-usage-without-signature-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "stage-client-certificate-acm-key-usage-without-signature-rejected"
GROUP = "client-certificates"
SERVICES = ["apigateway"]


def _code_and_message(fn) -> tuple[str, str]:
    """The refusal ``fn`` raises as (code, message); success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _cert_with_key_usage(cn: str, *, signature: bool) -> tuple[bytes, bytes]:
    """Self-signed RSA 2048 leaf, no EKU; key usage is keyEncipherment plus, optionally, signature."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    usage = x509.KeyUsage(
        digital_signature=signature, content_commitment=False, key_encipherment=True,
        data_encipherment=False, key_agreement=False, key_cert_sign=False, crl_sign=False,
        encipher_only=False, decipher_only=False)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=5))
            .add_extension(usage, critical=True)
            .sign(key, hashes.SHA256()))
    pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), pem_key


def _unthrottled(fn, tries: int = 8):
    """``fn()``, retried with backoff only while the control plane answers TooManyRequests."""
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == tries - 1:
                raise
            time.sleep(min(8.0, 2 ** n))


def _remove_cert(acm, arn: str) -> None:
    """DeleteCertificate, waiting with backoff while a stage still holds the certificate."""
    for n in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or n == 9:
                raise
            time.sleep(min(8.0, 2 ** n))


def _remove_api(ag, api_id: str) -> None:
    try:
        _unthrottled(lambda: ag.delete_rest_api(restApiId=api_id), tries=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStage refuses an ACM certificate whose key usage has neither digitalSignature nor
    keyAgreement and leaves the stage unchanged; adding digitalSignature makes it acceptable.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")
    base = ctx.unique_name("sim2real-ku-")

    imported = {}
    for signature in (False, True):
        pem, key = _cert_with_key_usage(f"{base}-{int(signature)}.example.com",
                                        signature=signature)
        arn = acm.import_certificate(Certificate=pem, PrivateKey=key,
                                     Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
        ctx.on_cleanup(lambda a=arn: _remove_cert(acm, a))
        imported[signature] = arn

    api_id = ag.create_rest_api(name=base, endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    stage = "beta"
    _unthrottled(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))

    def set_cert(value):
        return _unthrottled(lambda: ag.update_stage(
            restApiId=api_id, stageName=stage,
            patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": value}]))

    refused = _code_and_message(lambda: set_cert(imported[False]))
    assert refused == ("BadRequestException",
                       "ACM certificate Key Usage must include digitalSignature or keyAgreement "
                       "when present, but found [{Name: KEY_ENCIPHERMENT}]."), (
        f"a key usage without digitalSignature or keyAgreement gave {refused!r}"
    )
    unchanged = ag.get_stage(restApiId=api_id, stageName=stage)
    assert "clientCertificateId" not in unchanged, (
        f"the refused update left clientCertificateId {unchanged.get('clientCertificateId')!r}"
    )

    ok = set_cert(imported[True])
    assert ok.get("clientCertificateId") == imported[True], (
        f"the digitalSignature neighbour came back as {ok.get('clientCertificateId')!r}"
    )
    now = ag.get_stage(restApiId=api_id, stageName=stage).get("clientCertificateId")
    assert now == imported[True], f"GetStage then reported clientCertificateId {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
