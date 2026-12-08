"""stage-client-certificate-unknown-acm-arn-rejected."""
from __future__ import annotations

import datetime
import time
import uuid

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "stage-client-certificate-unknown-acm-arn-rejected"
GROUP = "client-certificates"
SERVICES = ["apigateway"]


def _rejection(call) -> tuple[str, str]:
    """(Error.Code, Error.Message) of the refusal; an accepted call fails loudly."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused; it returned {answer!r}")


def _p256_client_cert(cn: str) -> tuple[bytes, bytes]:
    """A self-signed ECDSA P-256 leaf for TLS client authentication."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=3))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def _paced(call, tries: int = 8):
    """Run ``call``, backing off only on the account-level TooManyRequestsException."""
    for i in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or i == tries - 1:
                raise
            time.sleep(min(8.0, 2 ** i))


def _release_cert(acm, arn: str) -> None:
    """Delete the imported certificate once no stage association holds it."""
    for i in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or i == 9:
                raise
            time.sleep(min(8.0, 2 ** i))


def _release_api(ag, api_id: str) -> None:
    try:
        _paced(lambda: ag.delete_rest_api(restApiId=api_id), tries=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateStage refuses a well-formed ACM certificate ARN that names no certificate and leaves the
    stage unchanged, while an imported certificate's ARN in the same field is accepted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")
    name = ctx.unique_name("sim2real-noacm-")

    pem, key = _p256_client_cert(f"{name}.example.com")
    real_arn = acm.import_certificate(Certificate=pem, PrivateKey=key,
                                      Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
    ctx.on_cleanup(lambda a=real_arn: _release_cert(acm, a))
    missing_arn = f"arn:aws:acm:{ctx.region}:{ctx.account}:certificate/{uuid.uuid4()}"

    api_id = ag.create_rest_api(name=name, endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _release_api(ag, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    stage = "edge"
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))

    def point_at(arn):
        return _paced(lambda: ag.update_stage(
            restApiId=api_id, stageName=stage,
            patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": arn}]))

    got = _rejection(lambda: point_at(missing_arn))
    assert got == ("BadRequestException",
                   "Certificate does not exist or is not owned by the caller's account."), (
        f"an ACM ARN naming no certificate gave {got!r}"
    )
    stage_now = ag.get_stage(restApiId=api_id, stageName=stage)
    assert "clientCertificateId" not in stage_now, (
        f"the refused update left clientCertificateId {stage_now.get('clientCertificateId')!r}"
    )

    taken = point_at(real_arn)
    assert taken.get("clientCertificateId") == real_arn, (
        f"the imported certificate's ARN came back as {taken.get('clientCertificateId')!r}"
    )
    reread = ag.get_stage(restApiId=api_id, stageName=stage).get("clientCertificateId")
    assert reread == real_arn, f"GetStage then reported clientCertificateId {reread!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
