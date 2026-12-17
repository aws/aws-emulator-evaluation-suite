"""client-certificate-delete-and-update-on-a-stage-acm-arn-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "client-certificate-delete-and-update-on-a-stage-acm-arn-rejected"
GROUP = "client-certificates"
SERVICES = ["acm", "apigateway"]

_NOT_FOUND_MSG = "Invalid client certificate id specified"
_IN_USE_HEAD = "Certificate arn:"
_IN_USE_TAIL = " is in use."


def _client_cert_pem(common_name: str) -> tuple[bytes, bytes]:
    """Self-signed RSA 2048 leaf for TLS client authentication, valid for two days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=30)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=2))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _patient(fn):
    """Run an API Gateway call, backing off on its per-account request rate."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)


def _forget_acm_cert(acm, arn: str) -> None:
    """Delete the ACM certificate once API Gateway has let go of it; gone already is fine."""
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
            time.sleep(min(2 ** attempt, 20))


def _forget_api(ag, api_id: str) -> None:
    try:
        _patient(lambda: ag.delete_rest_api(restApiId=api_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _forget_client_cert(ag, cert_id: str) -> None:
    try:
        ag.delete_client_certificate(clientCertificateId=cert_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateClientCertificate and DeleteClientCertificate answer NotFound for an ACM ARN a stage
    uses, and the stage and ACM keep the association; a generated certificate updates and deletes.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")

    cert_pem, key_pem = _client_cert_pem(ctx.unique_name("sim2real-xsvc-cc-") + ".example.com")
    acm_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
    ctx.on_cleanup(lambda a=acm_arn: _forget_acm_cert(acm, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", acm_arn), (
        "ImportCertificate returned a CertificateArn that is not an ACM certificate ARN "
        "in this account and Region"
    )

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ccapi-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _forget_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of length {len(api_id)} that is not ten lowercase alphanumerics"
    )
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    stage = "edge"
    _patient(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    _patient(lambda: ag.update_stage(
        restApiId=api_id, stageName=stage,
        patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": acm_arn}]))

    generated = ag.generate_client_certificate(
        description="sim2real generated control", tags={"sim2real": CHECK})["clientCertificateId"]
    ctx.on_cleanup(lambda c=generated: _forget_client_cert(ag, c))
    assert re.fullmatch(r"[a-z0-9]{6}", generated), (
        f"GenerateClientCertificate returned an id of length {len(generated)} that is not "
        f"six lowercase alphanumerics"
    )

    ag.update_client_certificate(
        clientCertificateId=generated,
        patchOperations=[{"op": "replace", "path": "/description", "value": "sim2real renamed"}])
    renamed = ag.get_client_certificate(clientCertificateId=generated).get("description")
    assert renamed == "sim2real renamed", (
        f"the generated certificate's description read back as {renamed!r} after its update"
    )

    got = _refusal(lambda: ag.update_client_certificate(
        clientCertificateId=acm_arn,
        patchOperations=[{"op": "replace", "path": "/description", "value": "sim2real renamed"}]))
    assert got == ("NotFoundException", _NOT_FOUND_MSG), (
        f"UpdateClientCertificate on the stage's ACM ARN answered {got!r}"
    )
    got = _refusal(lambda: ag.delete_client_certificate(clientCertificateId=acm_arn))
    assert got == ("NotFoundException", _NOT_FOUND_MSG), (
        f"DeleteClientCertificate on the stage's ACM ARN answered {got!r}"
    )

    held = ag.get_stage(restApiId=api_id, stageName=stage).get("clientCertificateId")
    assert held == acm_arn, (
        f"after the refused delete the stage's clientCertificateId was {held!r}, "
        f"expected the ACM ARN it was given"
    )
    status = acm.describe_certificate(CertificateArn=acm_arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the ACM certificate's status was {status!r}, expected 'ISSUED'"
    code, message = _refusal(lambda: acm.delete_certificate(CertificateArn=acm_arn))
    assert code == "ResourceInUseException" and message.startswith(_IN_USE_HEAD) \
        and message.endswith(_IN_USE_TAIL), (
        f"ACM DeleteCertificate while the stage still uses the certificate answered {code!r} "
        f"with a message that does not read 'Certificate arn:... is in use.'"
    )

    ag.delete_client_certificate(clientCertificateId=generated)
    got = _refusal(lambda: ag.get_client_certificate(clientCertificateId=generated))
    assert got == ("NotFoundException", _NOT_FOUND_MSG), (
        f"GetClientCertificate on the deleted generated certificate answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
