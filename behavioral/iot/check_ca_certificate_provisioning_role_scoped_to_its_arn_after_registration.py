"""ca-certificate-provisioning-role-scoped-to-its-arn-after-registration."""
from __future__ import annotations

import datetime
import hashlib
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "ca-certificate-provisioning-role-scoped-to-its-arn-after-registration"
GROUP = "provisioning"
SERVICES = ["iot"]

_JITP_TEMPLATE = json.dumps(
    {
        "Parameters": {"AWS::IoT::Certificate::Id": {"Type": "String"}},
        "Resources": {
            "certificate": {
                "Type": "AWS::IoT::Certificate",
                "Properties": {"CertificateId": {"Ref": "AWS::IoT::Certificate::Id"}, "Status": "ACTIVE"},
            }
        },
    },
    sort_keys=True,
)


def _self_signed_ca(common_name):
    """A fresh self-signed CA certificate as (PEM text, DER bytes)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode(), cert.public_bytes(serialization.Encoding.DER)


def _trust(account, source_arn):
    condition = {"StringEquals": {"aws:SourceAccount": account}}
    if source_arn:
        condition["ArnLike"] = {"aws:SourceArn": source_arn}
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "iot.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                    "Condition": condition,
                }
            ],
        }
    )


def _gone_ok(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _provisioning_role(ctx, iam, labels, source_arn):
    """A role IoT may assume for this account, optionally scoped to one source ARN."""
    name = ctx.unique_name("sim2real-jitp-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_trust(ctx.account, source_arn), Tags=labels
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="describe-certificates",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": {
                    "Effect": "Allow",
                    "Action": "iot:DescribeCertificate",
                    "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:cert/*",
                },
            }
        ),
    )
    ctx.on_cleanup(
        _gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="describe-certificates"), "NoSuchEntity")
    )
    return name, arn


def _attach_once_trusted(iot, ca_id, config, attempts=10):
    """UpdateCACertificate, retried only while IoT cannot yet assume a just-written role."""
    for attempt in range(attempts):
        try:
            return iot.update_ca_certificate(certificateId=ca_id, registrationConfig=config)
        except ClientError as exc:
            err = exc.response["Error"]
            not_yet = f"The role {config['roleArn']} included in the RegistrationConfig does not exist or cannot be assumed by AWS IoT."
            propagating = (err["Code"], err.get("Message")) == ("InvalidRequestException", not_yet)
            if not propagating or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _refusal(fn):
    """The (code, message) ``fn`` was refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CA registered without registrationConfig takes, through UpdateCACertificate, a role whose
    trust names that CA's ARN as aws:SourceArn; a role scoped to another CA ARN is refused.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/cross-service-confused-deputy-prevention.html
    """
    iot = ctx.client("iot")
    iam = ctx.client("iam")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    # Both roles exist before the CA so that they outlive it in teardown.
    other_ca_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:cacert/{'0' * 64}"
    scoped_name, scoped_arn = _provisioning_role(ctx, iam, labels, None)
    _, elsewhere_arn = _provisioning_role(ctx, iam, labels, other_ca_arn)

    pem, der = _self_signed_ca(ctx.unique_name("sim2real-ca-"))
    registered = iot.register_ca_certificate(
        caCertificate=pem,
        certificateMode="SNI_ONLY",
        setAsActive=False,
        allowAutoRegistration=False,
        tags=labels,
    )
    ca_id, ca_arn = registered["certificateId"], registered["certificateArn"]
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_ca_certificate(certificateId=ca_id), "ResourceNotFoundException"))

    assert ca_id == hashlib.sha256(der).hexdigest(), "the CA certificateId is not the SHA-256 of its DER bytes"
    assert ca_arn == f"arn:aws:iot:{ctx.region}:{ctx.account}:cacert/{ca_id}", (
        f"CA ARN is not cacert/<certificateId> in this account and region: {ca_arn!r}"
    )
    first = iot.describe_ca_certificate(certificateId=ca_id)
    assert not first.get("registrationConfig"), (
        f"a CA registered without registrationConfig reports one: {first.get('registrationConfig')!r}"
    )

    # The ARN is known only now, so the trust is narrowed to it after registration.
    iam.update_assume_role_policy(RoleName=scoped_name, PolicyDocument=_trust(ctx.account, ca_arn))
    _attach_once_trusted(iot, ca_id, {"templateBody": _JITP_TEMPLATE, "roleArn": scoped_arn})

    refused = _refusal(
        lambda: iot.update_ca_certificate(
            certificateId=ca_id,
            registrationConfig={"templateBody": _JITP_TEMPLATE, "roleArn": elsewhere_arn},
        )
    )
    code, message = refused
    assert code == "InvalidRequestException", f"a role whose trust names another CA's ARN: code {code!r}"
    # The refused role's ARN sits between the fixed prefix and the fixed reason.
    assert message.startswith("The role arn:aws:iam::") and message.endswith(
        " included in the RegistrationConfig does not exist or cannot be assumed by AWS IoT."
    ), f"a role whose trust names another CA's ARN: message of {len(message or '')} characters is not the not-assumable refusal"

    after = iot.describe_ca_certificate(certificateId=ca_id)
    config = after.get("registrationConfig") or {}
    assert config.get("roleArn") == scoped_arn, (
        f"registrationConfig must keep the role scoped to this CA: {config.get('roleArn')!r}"
    )
    assert json.loads(config.get("templateBody") or "null") == json.loads(_JITP_TEMPLATE), (
        f"registrationConfig templateBody {config.get('templateBody')!r}"
    )
    described = after["certificateDescription"]
    assert described["status"] == "INACTIVE", f"the update changed the CA status: {described['status']!r}"
    assert described["autoRegistrationStatus"] == "DISABLE", (
        f"autoRegistrationStatus {described.get('autoRegistrationStatus')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
