"""acm-certificate-on-two-stages-delete-rejected-until-the-last-stage-is-deleted."""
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

CHECK = "acm-certificate-on-two-stages-delete-rejected-until-the-last-stage-is-deleted"
GROUP = "client-certificates"
SERVICES = ["acm", "apigateway"]

_IN_USE_HEAD = "Certificate arn:"
_IN_USE_TAIL = " is in use."
_MISSING_HEAD = "Could not find certificate arn:"


def _mint(cn: str) -> tuple[bytes, bytes]:
    """PEM certificate and PKCS#8 key: self-signed RSA 3072, clientAuth usage, one day valid."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    who = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    t0 = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (
        x509.CertificateBuilder()
        .subject_name(who).issuer_name(who).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=1))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def _refused(fn) -> tuple[str, str]:
    """Error code and message of the refused call; a call that succeeds fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where a refusal was expected: {res!r}")


def _paced(fn):
    """Retry an API Gateway call a bounded number of times while it is rate limited."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(2 ** attempt)


def _drop_cert(acm, arn: str, *, gone_ok: bool) -> None:
    """Delete the ACM certificate, waiting a bounded time for API Gateway to release it."""
    for attempt in range(10):
        try:
            acm.delete_certificate(CertificateArn=arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException" and gone_ok:
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


def _drop_api(ag, api_id: str) -> None:
    try:
        _paced(lambda: ag.delete_rest_api(restApiId=api_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """One ACM certificate on two stages stays undeletable after one stage is deleted, and becomes
    deletable once the second stage is deleted too.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-acm-client-certificates.html
    """
    ag = ctx.client("apigateway")
    acm = ctx.client("acm")

    pem, key = _mint(ctx.unique_name("sim2real-xsvc-shared-") + ".example.com")
    arn = acm.import_certificate(
        Certificate=pem, PrivateKey=key,
        Tags=[{"Key": "sim2real", "Value": CHECK}])["CertificateArn"]
    ctx.on_cleanup(lambda a=arn: _drop_cert(acm, a, gone_ok=True))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/"
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", arn), (
        "ImportCertificate returned a CertificateArn that is not an ACM certificate ARN "
        "in this account and Region"
    )

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-twostage-"),
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of length {len(api_id)} that is not ten lowercase alphanumerics"
    )
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    deployment = _paced(lambda: ag.create_deployment(restApiId=api_id))["id"]
    stages = ("north", "south")
    for name in stages:
        _paced(lambda n=name: ag.create_stage(restApiId=api_id, stageName=n,
                                              deploymentId=deployment))
        _paced(lambda n=name: ag.update_stage(
            restApiId=api_id, stageName=n,
            patchOperations=[{"op": "replace", "path": "/clientCertificateId", "value": arn}]))
    for name in stages:
        named = ag.get_stage(restApiId=api_id, stageName=name).get("clientCertificateId")
        assert named == arn, f"stage {name!r} named {named!r}, expected the shared ACM ARN"

    code, message = _refused(lambda: acm.delete_certificate(CertificateArn=arn))
    assert code == "ResourceInUseException" and message.startswith(_IN_USE_HEAD) \
        and message.endswith(_IN_USE_TAIL), (
        f"deleting the certificate both stages present answered {code!r} with a message that "
        f"does not read 'Certificate arn:... is in use.'"
    )

    _paced(lambda: ag.delete_stage(restApiId=api_id, stageName="north"))
    got = _refused(lambda: ag.get_stage(restApiId=api_id, stageName="north"))
    assert got == ("NotFoundException", "Invalid stage identifier specified"), (
        f"GetStage on the deleted stage answered {got!r}"
    )
    code, message = _refused(lambda: acm.delete_certificate(CertificateArn=arn))
    assert code == "ResourceInUseException" and message.startswith(_IN_USE_HEAD) \
        and message.endswith(_IN_USE_TAIL), (
        f"deleting the certificate the remaining stage still presents answered {code!r} with a "
        f"message that does not read 'Certificate arn:... is in use.'"
    )
    status = acm.describe_certificate(CertificateArn=arn)["Certificate"]["Status"]
    assert status == "ISSUED", f"the shared certificate's status was {status!r}, expected ISSUED"

    _paced(lambda: ag.delete_stage(restApiId=api_id, stageName="south"))
    _drop_cert(acm, arn, gone_ok=False)
    code, message = _refused(lambda: acm.describe_certificate(CertificateArn=arn))
    assert code == "ResourceNotFoundException" and message.startswith(_MISSING_HEAD) \
        and message.endswith("."), (
        f"DescribeCertificate after both stages released and the certificate was deleted "
        f"answered {code!r} with a message that does not read 'Could not find certificate arn:....'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
