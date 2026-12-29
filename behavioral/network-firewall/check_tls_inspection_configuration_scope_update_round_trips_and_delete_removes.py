"""tls-inspection-configuration-scope-update-round-trips-and-delete-removes."""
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

CHECK = "tls-inspection-configuration-scope-update-round-trips-and-delete-removes"
GROUP = "tls-inspection"
SERVICES = ["network-firewall"]

_NOT_FOUND = "No object with the provided name or resource identifier was found"
_STALE = "Update token isn't valid."
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _token(value):
    """True when ``value`` is a non-empty update token within the model's 1024-character bound."""
    return isinstance(value, str) and 1 <= len(value) <= 1024


def _self_signed_ca():
    """A throwaway CA certificate and its key, PEM-encoded, valid for two days."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lifecycle-ca.example.com")])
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


def _ports(read):
    """The destination port ranges of the one scope a configuration read returns."""
    configs = read["TLSInspectionConfiguration"]["ServerCertificateConfigurations"]
    assert len(configs) == 1, f"expected one server certificate configuration, got {configs!r}"
    return [(p["FromPort"], p["ToPort"]) for s in configs[0]["Scopes"] for p in s["DestinationPorts"]]


def _read_if(read, holds):
    """``read`` when ``holds(read)``, else None, so a poll can return the matching read."""
    return read if holds(read) else None


def _listed(nfw, name):
    pages = nfw.get_paginator("list_tls_inspection_configurations").paginate()
    return any(m["Name"] == name for p in pages for m in p["TLSInspectionConfigurations"])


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


def _tls_config(ca_arn, port):
    scope = {"Sources": [{"AddressDefinition": "10.20.0.0/16"}],
             "Destinations": [{"AddressDefinition": "0.0.0.0/0"}],
             "SourcePorts": [{"FromPort": 0, "ToPort": 65535}],
             "DestinationPorts": [{"FromPort": port, "ToPort": port}],
             "Protocols": [6]}
    return {"ServerCertificateConfigurations": [
        {"CertificateAuthorityArn": ca_arn, "Scopes": [scope]}]}


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A TLS inspection configuration reads back its CA and scope, an update with the current token
    replaces the scope while a stale token is refused, and a delete makes it unreadable and unlisted.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/updating-tls-configuration.html
    """
    nfw = ctx.client("network-firewall")
    acm = ctx.client("acm")
    name = ctx.unique_name("sim2real-tlslife-")

    cert_pem, key_pem = _self_signed_ca()
    ca_arn = acm.import_certificate(
        Certificate=cert_pem, PrivateKey=key_pem,
        Tags=[{"Key": "sim2real", "Value": name}])["CertificateArn"]
    ctx.on_cleanup(_drop_cert(ctx, acm, ca_arn))
    assert re.fullmatch(
        rf"arn:[^:]+:acm:{re.escape(ctx.region)}:{ctx.account}:certificate/{_UUID}", ca_arn
    ), f"the imported certificate ARN is {ca_arn!r}"

    ctx.on_cleanup(_drop_tls(ctx, nfw, name))
    created = nfw.create_tls_inspection_configuration(
        TLSInspectionConfigurationName=name, TLSInspectionConfiguration=_tls_config(ca_arn, 443),
        Description="inspect outbound https", Tags=[{"Key": "sim2real", "Value": name}])
    first_token = created["UpdateToken"]
    assert _token(first_token), f"the create answered update token {first_token!r}"
    arn = created["TLSInspectionConfigurationResponse"]["TLSInspectionConfigurationArn"]
    assert arn == (f"arn:aws:network-firewall:{ctx.region}:{ctx.account}:tls-configuration/{name}"), (
        f"the configuration ARN has an unexpected shape: {arn.rsplit(':', 1)[-1]!r}"
    )

    read = nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationArn=arn)
    meta = read["TLSInspectionConfigurationResponse"]
    assert meta["TLSInspectionConfigurationStatus"] == "ACTIVE", (
        f"a new configuration reads {meta['TLSInspectionConfigurationStatus']!r}"
    )
    assert meta.get("NumberOfAssociations") == 0, (
        f"an unreferenced configuration counts {meta.get('NumberOfAssociations')!r} associations"
    )
    assert meta.get("Description") == "inspect outbound https", f"description {meta.get('Description')!r}"
    assert read["UpdateToken"] == first_token, "a read returned a token other than the create's"
    sent_ca = read["TLSInspectionConfiguration"]["ServerCertificateConfigurations"][0]
    assert sent_ca.get("CertificateAuthorityArn") == ca_arn, "the CA certificate did not round-trip"
    assert _ports(read) == [(443, 443)], f"destination ports read back as {_ports(read)!r}"
    _wait(ctx, "the configuration to be listed", lambda: _listed(nfw, name))

    updated = nfw.update_tls_inspection_configuration(
        TLSInspectionConfigurationName=name, TLSInspectionConfiguration=_tls_config(ca_arn, 8443),
        UpdateToken=first_token)
    assert _token(updated["UpdateToken"]), f"the update answered token {updated['UpdateToken']!r}"
    assert updated["UpdateToken"] != first_token, "the accepted update did not issue a new token"

    stale = _refusal(lambda: nfw.update_tls_inspection_configuration(
        TLSInspectionConfigurationName=name, TLSInspectionConfiguration=_tls_config(ca_arn, 9443),
        UpdateToken=first_token))
    assert stale == ("InvalidTokenException", _STALE), f"an update with a used token answered {stale!r}"

    after = _wait(ctx, "the accepted update to read back", lambda: _read_if(
        nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationName=name),
        lambda r: _ports(r) == [(8443, 8443)]))
    assert after["UpdateToken"] == updated["UpdateToken"], "the refused update moved the token"

    nfw.delete_tls_inspection_configuration(TLSInspectionConfigurationName=name)
    _wait(ctx, "the configuration to be deleted", lambda: _absent(
        lambda: nfw.describe_tls_inspection_configuration(TLSInspectionConfigurationName=name)))
    gone = _refusal(lambda: nfw.describe_tls_inspection_configuration(
        TLSInspectionConfigurationArn=arn))
    assert gone == ("ResourceNotFoundException", _NOT_FOUND), f"reading it by ARN answered {gone!r}"
    dead = _refusal(lambda: nfw.update_tls_inspection_configuration(
        TLSInspectionConfigurationName=name, TLSInspectionConfiguration=_tls_config(ca_arn, 443),
        UpdateToken=updated["UpdateToken"]))
    assert dead == ("ResourceNotFoundException", _NOT_FOUND), f"updating it answered {dead!r}"
    _wait(ctx, "the configuration to leave the list", lambda: not _listed(nfw, name))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
