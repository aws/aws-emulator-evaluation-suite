"""update-stage-acm-client-certificate-without-client-auth-eku-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from behavioral_harness import tags

CHECK = "update-stage-acm-client-certificate-without-client-auth-eku-rejected"
GROUP = "stage"
SERVICES = ["apigateway"]

_STAGE = "tls1"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _pem_pair(common_name: str, usage) -> tuple[bytes, bytes]:
    """A self-signed RSA 2048 certificate valid now whose only EKU is ``usage``; (cert, key) PEM."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def _drop_certificate(acm, arn: str) -> None:
    """Delete an ACM certificate, backing off while a just-deleted API still holds it."""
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ACM certificate whose extended key usage omits clientAuth cannot be a stage's backend
    client certificate: UpdateStage refuses it and the stage keeps none, while a clientAuth twin is taken.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")

    def imported(label: str, usage) -> str:
        cert, key = _pem_pair(ctx.unique_name(f"sim2real-{label}-") + ".example.com", usage)
        arn = acm.import_certificate(
            Certificate=cert, PrivateKey=key, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["CertificateArn"]
        ctx.on_cleanup(lambda a=arn: _drop_certificate(acm, a))
        return arn

    server_only = imported("srv", ExtendedKeyUsageOID.SERVER_AUTH)
    client_auth = imported("cli", ExtendedKeyUsageOID.CLIENT_AUTH)

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-acm-eku-"), description="sim2real client certificate EKU",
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
    assert ag.get_stage(restApiId=api_id, stageName=_STAGE).get("clientCertificateId") is None, (
        "a new stage must start with no client certificate"
    )

    got = _refusal(lambda: ag.update_stage(restApiId=api_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/clientCertificateId", "value": server_only}]))
    found = f"[{{Name: TLS_WEB_SERVER_AUTHENTICATION,OID: {ExtendedKeyUsageOID.SERVER_AUTH.dotted_string}}}]"
    want = (
        "BadRequestException",
        f"ACM certificate Extended Key Usage must include clientAuth when present, but found {found}.",
    )
    assert got == want, f"UpdateStage with a serverAuth-only ACM certificate answered {got!r}"

    after = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("clientCertificateId")
    assert after is None, "the refused patch left a clientCertificateId on the stage"

    ag.update_stage(restApiId=api_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/clientCertificateId", "value": client_auth}])
    taken = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("clientCertificateId")
    assert taken == client_auth, "the clientAuth ACM certificate was not reported by GetStage"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
