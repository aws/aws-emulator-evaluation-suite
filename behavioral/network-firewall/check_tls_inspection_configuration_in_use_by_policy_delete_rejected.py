"""tls-inspection-configuration-in-use-by-policy-delete-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "tls-inspection-configuration-in-use-by-policy-delete-rejected"
GROUP = "tls-inspection"
SERVICES = ["network-firewall"]

_IN_USE = "Unable to delete the object because it is still in use"
_NOT_FOUND = "No object with the provided name or resource identifier was found"
_FORWARD = ["aws:forward_to_sfe"]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _self_signed_ca():
    """A throwaway CA certificate and its key, PEM-encoded, valid for two days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "outbound-ca.example.com")])
    now = datetime.datetime.now(datetime.timezone.utc)
    usage = x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=True, encipher_only=False, decipher_only=False)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=10))
            .not_valid_after(now + datetime.timedelta(days=2))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(usage, critical=True)
            .sign(key, hashes.SHA256()))
    pem_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), pem_key


def _wait(ctx, what, probe, budget_s=300.0):
    """Poll ``probe()`` every 2 s until it returns truthy; raise naming ``what`` on timeout."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(2)


def _absent(fn):
    """True once ``fn()`` answers ResourceNotFoundException; any other refusal raises."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn()`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _associations(nfw, name):
    return nfw.describe_tls_inspection_configuration(
        TLSInspectionConfigurationName=name)["TLSInspectionConfigurationResponse"].get(
        "NumberOfAssociations")


def _cert_free(acm, arn):
    return not acm.describe_certificate(CertificateArn=arn)["Certificate"].get("InUseBy")


def _drop_cert(ctx, acm, arn):
    """Delete the imported certificate once no configuration holds it."""
    def undo():
        try:
            _wait(ctx, "the certificate to be released", lambda: _cert_free(acm, arn))
            acm.delete_certificate(CertificateArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _drop_tls(ctx, nfw, name):
    """Delete the configuration once no policy references it, then wait until it is gone."""
    def undo():
        try:
            _wait(ctx, f"{name} to lose its associations", lambda: _associations(nfw, name) == 0)
            nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _wait(ctx, f"{name} to be deleted", lambda: _absent(
            lambda: nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationName=name)))
    return undo


def _drop_policy(ctx, nfw, name):
    """Delete the policy and wait until a read no longer finds it."""
    def undo():
        try:
            nfw.delete_firewall_policy(FirewallPolicyName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _wait(ctx, f"{name} to be deleted", lambda: _absent(
            lambda: nfw.describe_firewall_policy(FirewallPolicyName=name)))
    return undo


def _tls_config(ca_arn):
    scope = {"Sources": [{"AddressDefinition": "10.20.0.0/16"}],
             "Destinations": [{"AddressDefinition": "0.0.0.0/0"}],
             "SourcePorts": [{"FromPort": 0, "ToPort": 65535}],
             "DestinationPorts": [{"FromPort": 443, "ToPort": 443}],
             "Protocols": [6]}
    return {"ServerCertificateConfigurations": [
        {"CertificateAuthorityArn": ca_arn, "Scopes": [scope]}]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A TLS inspection configuration a firewall policy references cannot be deleted
    (InvalidOperationException) and stays readable; once the policy is gone the delete succeeds.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/deleting-tls-configuration.html
    """
    nfw = ctx.client("network-firewall")
    acm = ctx.client("acm")
    tls_name = ctx.unique_name("sim2real-tlsuse-")
    spare_name = ctx.unique_name("sim2real-tlsspare-")
    policy_name = ctx.unique_name("sim2real-tlsusepol-")

    cert_pem, key_pem = _self_signed_ca()
    ca_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": tls_name}])["CertificateArn"]
    ctx.on_cleanup(_drop_cert(ctx, acm, ca_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/{_UUID}", ca_arn
    ), f"the imported certificate ARN is {ca_arn!r}"

    ctx.on_cleanup(_drop_tls(ctx, nfw, tls_name))
    created = nfw.create_tls_inspection_configuration(
        TLSInspectionConfigurationName=tls_name, TLSInspectionConfiguration=_tls_config(ca_arn),
        Tags=[{"Key": "sim2real", "Value": tls_name}])["TLSInspectionConfigurationResponse"]
    tls_arn = created["TLSInspectionConfigurationArn"]
    assert re.fullmatch(
        rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
        rf"tls-configuration/{re.escape(tls_name)}", tls_arn
    ), f"the created configuration's ARN is {tls_arn!r}"

    ctx.on_cleanup(_drop_tls(ctx, nfw, spare_name))
    nfw.create_tls_inspection_configuration(
        TLSInspectionConfigurationName=spare_name, TLSInspectionConfiguration=_tls_config(ca_arn),
        Tags=[{"Key": "sim2real", "Value": spare_name}])

    policy = {"StatelessDefaultActions": _FORWARD, "StatelessFragmentDefaultActions": _FORWARD,
              "TLSInspectionConfigurationArn": tls_arn}
    ctx.on_cleanup(_drop_policy(ctx, nfw, policy_name))
    nfw.create_firewall_policy(FirewallPolicyName=policy_name, FirewallPolicy=policy,
                               Tags=[{"Key": "sim2real", "Value": policy_name}])

    read = nfw.describe_firewall_policy(FirewallPolicyName=policy_name)["FirewallPolicy"]
    assert read.get("TLSInspectionConfigurationArn") == tls_arn, (
        f"the policy reads back TLS configuration {read.get('TLSInspectionConfigurationArn')!r}"
    )
    _wait(ctx, "the referenced configuration to count one association",
          lambda: _associations(nfw, tls_name) == 1)

    # Positive control: an unreferenced configuration from the same certificate deletes at once.
    nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationName=spare_name)
    _wait(ctx, "the unreferenced configuration to be deleted", lambda: _absent(
        lambda: nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationName=spare_name)))

    got = _refusal(lambda: nfw.delete_tls_inspection_configuration(
        TLSInspectionConfigurationName=tls_name))
    assert got == ("InvalidOperationException", _IN_USE), (
        f"deleting a referenced TLS inspection configuration answered {got!r}"
    )
    kept = nfw.describe_tls_inspection_configuration(
        TLSInspectionConfigurationName=tls_name)["TLSInspectionConfigurationResponse"]
    assert kept["TLSInspectionConfigurationStatus"] == "ACTIVE", (
        f"the refused delete left the configuration {kept['TLSInspectionConfigurationStatus']!r}"
    )
    assert kept["TLSInspectionConfigurationArn"] == tls_arn, "the configuration's ARN changed"

    _drop_policy(ctx, nfw, policy_name)()
    _wait(ctx, "the configuration to lose its association",
          lambda: _associations(nfw, tls_name) == 0)
    nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationName=tls_name)
    _wait(ctx, "the released configuration to be deleted", lambda: _absent(
        lambda: nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationName=tls_name)))

    gone = _refusal(lambda: nfw.describe_tls_inspection_configuration(
        TLSInspectionConfigurationArn=tls_arn))
    assert gone == ("ResourceNotFoundException", _NOT_FOUND), (
        f"reading the deleted configuration by ARN answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
