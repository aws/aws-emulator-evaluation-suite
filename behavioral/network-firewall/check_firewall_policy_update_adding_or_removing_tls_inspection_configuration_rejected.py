"""firewall-policy-update-adding-or-removing-tls-inspection-configuration-rejected."""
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

CHECK = "firewall-policy-update-adding-or-removing-tls-inspection-configuration-rejected"
GROUP = "tls-inspection"
SERVICES = ["network-firewall"]

_ADD_OR_REMOVE = (
    "TLS inspection configuration can't be added or removed when updating your firewall policy"
)
_FORWARD = ["aws:forward_to_sfe"]
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _self_signed_ca():
    """A throwaway CA certificate and its key, PEM-encoded, valid for two days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "policy-ca.example.com")])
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
    """UpdateFirewallPolicy refuses to add a TLS inspection configuration to a policy created without
    one, or to remove one (InvalidRequestException), yet swaps one configuration for another.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/managing-tls-configuration.html
    """
    nfw = ctx.client("network-firewall")
    acm = ctx.client("acm")
    first = ctx.unique_name("sim2real-tlsswapa-")
    second = ctx.unique_name("sim2real-tlsswapb-")
    plain = ctx.unique_name("sim2real-tlsplainpol-")
    inspecting = ctx.unique_name("sim2real-tlsinsppol-")

    cert_pem, key_pem = _self_signed_ca()
    ca_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": first}])["CertificateArn"]
    ctx.on_cleanup(_drop_cert(ctx, acm, ca_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/{_UUID}", ca_arn
    ), f"the imported certificate ARN is {ca_arn!r}"

    arns = {}
    for name in (first, second):
        ctx.on_cleanup(_drop_tls(ctx, nfw, name))
        arns[name] = nfw.create_tls_inspection_configuration(
            TLSInspectionConfigurationName=name, TLSInspectionConfiguration=_tls_config(ca_arn),
            Tags=[{"Key": "sim2real", "Value": name}],
        )["TLSInspectionConfigurationResponse"]["TLSInspectionConfigurationArn"]
        assert re.fullmatch(
            rf"arn:[^:]+:network-firewall:{re.escape(ctx.region)}:{ctx.account}:"
            rf"tls-configuration/{re.escape(name)}", arns[name]
        ), f"the created configuration's ARN is {arns[name]!r}"
    assert arns[first] != arns[second], "two configurations answered the same ARN"

    base = {"StatelessDefaultActions": _FORWARD, "StatelessFragmentDefaultActions": _FORWARD}
    ctx.on_cleanup(_drop_policy(ctx, nfw, plain))
    nfw.create_firewall_policy(FirewallPolicyName=plain, FirewallPolicy=base,
                               Tags=[{"Key": "sim2real", "Value": plain}])
    ctx.on_cleanup(_drop_policy(ctx, nfw, inspecting))
    nfw.create_firewall_policy(
        FirewallPolicyName=inspecting,
        FirewallPolicy=dict(base, TLSInspectionConfigurationArn=arns[first]),
        Tags=[{"Key": "sim2real", "Value": inspecting}])

    # Positive control: the inspecting policy swaps its configuration for the second one.
    token = nfw.describe_firewall_policy(FirewallPolicyName=inspecting)["UpdateToken"]
    nfw.update_firewall_policy(
        FirewallPolicyName=inspecting, UpdateToken=token,
        FirewallPolicy=dict(base, TLSInspectionConfigurationArn=arns[second]))
    _wait(ctx, "the policy to read back the second configuration", lambda: nfw.describe_firewall_policy(
        FirewallPolicyName=inspecting)["FirewallPolicy"].get("TLSInspectionConfigurationArn")
        == arns[second])
    _wait(ctx, "the second configuration to count the policy",
          lambda: _associations(nfw, second) == 1)

    token = nfw.describe_firewall_policy(FirewallPolicyName=plain)["UpdateToken"]
    added = _refusal(lambda: nfw.update_firewall_policy(
        FirewallPolicyName=plain, UpdateToken=token,
        FirewallPolicy=dict(base, TLSInspectionConfigurationArn=arns[first])))
    assert added == ("InvalidRequestException", _ADD_OR_REMOVE), (
        f"adding a TLS inspection configuration to an existing policy answered {added!r}"
    )
    after_add = nfw.describe_firewall_policy(FirewallPolicyName=plain)
    assert "TLSInspectionConfigurationArn" not in after_add["FirewallPolicy"], (
        f"the refused update still set {after_add['FirewallPolicy'].get('TLSInspectionConfigurationArn')!r}"
    )
    assert after_add["UpdateToken"] == token, "the refused update advanced the policy's token"

    token = nfw.describe_firewall_policy(FirewallPolicyName=inspecting)["UpdateToken"]
    removed = _refusal(lambda: nfw.update_firewall_policy(
        FirewallPolicyName=inspecting, UpdateToken=token, FirewallPolicy=base))
    assert removed == ("InvalidRequestException", _ADD_OR_REMOVE), (
        f"removing the TLS inspection configuration from a policy answered {removed!r}"
    )
    kept = nfw.describe_firewall_policy(FirewallPolicyName=inspecting)["FirewallPolicy"]
    assert kept.get("TLSInspectionConfigurationArn") == arns[second], (
        f"the refused removal left {kept.get('TLSInspectionConfigurationArn')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
