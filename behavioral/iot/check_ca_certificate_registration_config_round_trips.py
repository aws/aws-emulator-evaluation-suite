"""ca-certificate-registration-config-round-trips."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ca-certificate-registration-config-round-trips"
GROUP = "certificates"
SERVICES = ["iot"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "iot.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_PROVISION = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["iot:CreateThing", "iot:DescribeCertificate", "iot:UpdateCertificate",
                   "iot:AttachThingPrincipal"],
        "Resource": "*",
    }],
}


def _template() -> str:
    """A just-in-time provisioning body: one thing named after the device certificate's CN."""
    return json.dumps({
        "Parameters": {
            "AWS::IoT::Certificate::CommonName": {"Type": "String"},
            "AWS::IoT::Certificate::Id": {"Type": "String"},
        },
        "Resources": {
            "thing": {
                "Type": "AWS::IoT::Thing",
                "Properties": {"ThingName": {"Ref": "AWS::IoT::Certificate::CommonName"}},
            },
            "certificate": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"},
                               "Status": "ACTIVE"},
            },
        },
    }, sort_keys=True)


def _ca_pem(common_name: str) -> str:
    """A fresh self-signed CA certificate, so the registration is new in every run."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _retire(iot, ca_id) -> None:
    """Deactivate the CA, which DeleteCACertificate requires, then delete it."""
    iot.update_ca_certificate(certificateId=ca_id, newStatus="INACTIVE")
    iot.delete_ca_certificate(certificateId=ca_id)


def _register(iot, **kwargs):
    """RegisterCACertificate, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return iot.register_ca_certificate(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeCACertificate returns the certificateMode and every registrationConfig member that
    RegisterCACertificate set; the live CA activates, and once deleted can no longer be read or
    reactivated.
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-jitp-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="provision",
                        PolicyDocument=json.dumps(_PROVISION))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="provision"),
        "NoSuchEntity",
    ))

    pem = _ca_pem(ctx.unique_name("sim2real-ca-"))
    body = _template()
    reg = _register(
        iot,
        caCertificate=pem,
        certificateMode="SNI_ONLY",
        setAsActive=False,
        allowAutoRegistration=True,
        registrationConfig={"templateBody": body, "roleArn": role_arn},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ca_id = reg["certificateId"]
    ctx.on_cleanup(_teardown(lambda: _retire(iot, ca_id), "ResourceNotFoundException"))

    out = iot.describe_ca_certificate(certificateId=ca_id)
    desc = out["certificateDescription"]
    assert desc["certificateMode"] == "SNI_ONLY", f"certificateMode read back {desc['certificateMode']!r}"
    assert desc["certificateId"] == ca_id, "describe returned another certificate's id"
    assert desc["certificateArn"] == reg["certificateArn"], (
        "describe certificateArn differs from the ARN RegisterCACertificate returned"
    )
    assert desc["status"] == "INACTIVE", f"setAsActive=False read back status {desc['status']!r}"
    assert desc["autoRegistrationStatus"] == "ENABLE", (
        f"allowAutoRegistration=True read back {desc['autoRegistrationStatus']!r}"
    )
    assert desc["certificatePem"].strip() == pem.strip(), "certificatePem differs from the registered PEM"

    config = out["registrationConfig"]
    assert config.get("roleArn") == role_arn, f"registrationConfig.roleArn read back {config.get('roleArn')!r}"
    assert config.get("templateBody") is not None, f"registrationConfig lost templateBody: {sorted(config)!r}"
    assert json.loads(config["templateBody"]) == json.loads(body), (
        f"registrationConfig.templateBody read back {config['templateBody']!r}"
    )

    iot.update_ca_certificate(certificateId=ca_id, newStatus="ACTIVE")
    status = iot.describe_ca_certificate(certificateId=ca_id)["certificateDescription"]["status"]
    assert status == "ACTIVE", f"the live CA read back status {status!r} after its activation"

    _retire(iot, ca_id)
    code, message = _error(lambda: iot.describe_ca_certificate(certificateId=ca_id))
    assert (code, message) == ("ResourceNotFoundException", "Requested CA Certificate does not exist."), (
        f"describe of the deleted CA gave {(code, message)!r}"
    )
    code, _ = _error(lambda: iot.update_ca_certificate(certificateId=ca_id, newStatus="ACTIVE"))
    assert code == "ResourceNotFoundException", f"reactivating the deleted CA gave {code!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
