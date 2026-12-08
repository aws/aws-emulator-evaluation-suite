"""update-stage-client-certificate-id-takes-an-imported-acm-certificate-arn."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "update-stage-client-certificate-id-takes-an-imported-acm-certificate-arn"
GROUP = "stage"
SERVICES = ["apigateway"]

_STAGE = "edge1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found`` codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _client_auth_pem(common_name: str) -> tuple[bytes, bytes]:
    """A self-signed RSA 2048 certificate valid now, with the clientAuth EKU; (cert, key) PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _release_certificate(acm, arn: str) -> None:
    """Delete an ACM certificate, waiting with backoff while a deleted API still holds it."""
    delay = 2.0
    for attempt in range(8):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stage's clientCertificateId holds an API Gateway-generated certificate id or an imported
    ACM certificate ARN alike; GetStage reports whichever was set, and the ACM one is not listed
    among API Gateway's own client certificates.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")

    cert_pem, key_pem = _client_auth_pem(ctx.unique_name("sim2real-backend-") + ".example.com")
    acm_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["CertificateArn"]
    ctx.on_cleanup(lambda a=acm_arn: _release_certificate(acm, a))

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-acm-cc-"), description="sim2real stage client certificate",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    generated = ag.generate_client_certificate(
        description="sim2real stage client certificate", tags={"sim2real": CHECK},
    )["clientCertificateId"]
    ctx.on_cleanup(_teardown(
        lambda c=generated: ag.delete_client_certificate(clientCertificateId=c), "NotFoundException",
    ))

    ag.update_stage(restApiId=api_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/clientCertificateId", "value": generated}])
    held = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("clientCertificateId")
    assert held == generated, "GetStage did not report the API Gateway-generated certificate id just set"

    patched = ag.update_stage(restApiId=api_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/clientCertificateId", "value": acm_arn}])
    assert patched.get("clientCertificateId") == acm_arn, (
        "UpdateStage did not answer with the ACM certificate ARN it was given"
    )
    stage = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage.get("clientCertificateId") == acm_arn, (
        f"GetStage reports a clientCertificateId of shape "
        f"{str(stage.get('clientCertificateId')).split(':')[:3]!r}, expected the ACM certificate ARN"
    )

    pages = ag.get_paginator("get_client_certificates").paginate()
    own_ids = {c["clientCertificateId"] for p in pages for c in p.get("items", [])}
    assert generated in own_ids, "the generated client certificate is missing from GetClientCertificates"
    assert acm_arn not in own_ids, "GetClientCertificates listed the ACM certificate as its own"

    direct = ag.get_client_certificate(clientCertificateId=generated)["clientCertificateId"]
    assert direct == generated, "GetClientCertificate answered for a different certificate id"
    ag.delete_client_certificate(clientCertificateId=generated)
    still = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("clientCertificateId")
    assert still == acm_arn, (
        "deleting the no-longer-assigned generated certificate changed the stage's ACM certificate"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
