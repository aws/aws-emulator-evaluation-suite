"""create-session-alias-arn-follows-moved-trust-anchor-alias."""
from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-session-alias-arn-follows-moved-trust-anchor-alias"
GROUP = "aliases"
SERVICES = ["rolesanywhere"]

_LABEL = [{"key": "sim2real", "value": "alias-move"}]
# The model's Uuid pattern for trust anchor and profile ids.
_ID = re.compile(r"[a-f0-9]{8}-([a-z0-9]{4}-){3}[a-z0-9]{12}")
_UNTRUSTED = (403, "AccessDeniedException", {"message": "Untrusted signing certificate"})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _authority(label: str):
    """A P-256 root CA named ``label``: (key, certificate, PEM)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    usage = x509.KeyUsage(False, False, False, False, False, True, True, False, False)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=3))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage, critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert, cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _workload(issuer_key, issuer_cert, label: str):
    """An end-entity P-256 certificate for ``label`` issued by the given CA: (key, certificate)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    usage = x509.KeyUsage(True, False, False, False, False, False, False, False, False)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)]))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .sign(issuer_key, hashes.SHA256())
    )
    return key, cert


def _session(ctx, key, cert, anchor_arn: str, profile_arn: str, role_arn: str):
    """A CreateSession request signed with ``key``/``cert``: (status, error type, parsed body)."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    base = ctx.service_url(f"https://rolesanywhere.{ctx.region}.amazonaws.com")
    host = urllib.parse.urlparse(base).netloc
    payload = json.dumps(
        {"trustAnchorArn": anchor_arn, "profileArn": profile_arn, "roleArn": role_arn}
    ).encode()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    chain = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()
    signed = {"content-type": "application/json", "host": host, "x-amz-date": stamp,
              "x-amz-x509": chain}
    names = ";".join(sorted(signed))
    canonical = "\n".join(
        ["POST", "/sessions", ""]
        + [f"{k}:{signed[k]}" for k in sorted(signed)]
        + ["", names, hashlib.sha256(payload).hexdigest()]
    )
    scope = f"{stamp[:8]}/{ctx.region}/rolesanywhere/aws4_request"
    to_sign = "\n".join(
        ["AWS4-X509-ECDSA-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()]
    )
    sig = key.sign(to_sign.encode(), ec.ECDSA(hashes.SHA256())).hex()
    auth = (f"AWS4-X509-ECDSA-SHA256 Credential={cert.serial_number}/{scope}, "
            f"SignedHeaders={names}, Signature={sig}")
    req = urllib.request.Request(
        f"{base}/sessions", data=payload, method="POST",
        headers={"Content-Type": "application/json", "X-Amz-Date": stamp,
                 "X-Amz-X509": chain, "Authorization": auth},
    )
    try:
        with urllib.request.urlopen(req, timeout=30,
                                    context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, "", json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {"raw": raw.decode("utf-8", "replace")}
        kind = (exc.headers.get("x-amzn-ErrorType") or "").split(":")[0]
        return exc.code, kind, body


def _until(ctx, attempt, done, what: str, budget_s: float = 120.0):
    """Repeat ``attempt()`` with backoff until ``done(result)``, at most 10 tries in the budget."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60))
    deadline = time.monotonic() + cap
    pause = 1.0
    result = attempt()
    for _ in range(9):
        if done(result) or time.monotonic() + pause > deadline:
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
        result = attempt()
    assert done(result), f"{what}: last answer {result!r}"
    return result


def _holder_of(ra, alias_arn: str):
    """The id of the trust anchor ``alias_arn`` names, or None while it names none."""
    try:
        return ra.get_trust_anchor(trustAnchorId=alias_arn)["trustAnchor"]["trustAnchorId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """CreateSession named by trust anchor and profile alias ARNs authenticates against whichever
    trust anchor holds the alias: after the alias moves, the new CA's certificate is accepted and
    the old CA's is refused.
    """
    ra = ctx.client("rolesanywhere")
    iam = ctx.client("iam")
    alias = ctx.unique_name("sim2real-ta-alias-")
    old_key, old_ca, old_pem = _authority(ctx.unique_name("sim2real-old-root-"))
    new_key, new_ca, new_pem = _authority(ctx.unique_name("sim2real-new-root-"))
    old_leaf = _workload(old_key, old_ca, ctx.unique_name("sim2real-old-wl-"))
    new_leaf = _workload(new_key, new_ca, ctx.unique_name("sim2real-new-wl-"))

    holder = ra.create_trust_anchor(
        name=ctx.unique_name("sim2real-ta-first-"), aliasName=alias, enabled=True, tags=_LABEL,
        source={"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": old_pem}},
    )["trustAnchor"]
    ctx.on_cleanup(_teardown(lambda i=holder["trustAnchorId"]: ra.delete_trust_anchor(
        trustAnchorId=i), "ResourceNotFoundException"))
    assert _ID.fullmatch(holder["trustAnchorId"]), "first trustAnchorId is not a UUID"
    successor = ra.create_trust_anchor(
        name=ctx.unique_name("sim2real-ta-second-"), enabled=True, tags=_LABEL,
        source={"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": new_pem}},
    )["trustAnchor"]
    ctx.on_cleanup(_teardown(lambda i=successor["trustAnchorId"]: ra.delete_trust_anchor(
        trustAnchorId=i), "ResourceNotFoundException"))
    assert _ID.fullmatch(successor["trustAnchorId"]), "second trustAnchorId is not a UUID"
    assert successor["trustAnchorId"] != holder["trustAnchorId"], "two creates shared one id"
    alias_arn = holder["aliasArn"]
    assert alias_arn == (f"arn:aws:rolesanywhere:{ctx.region}:{ctx.account}"
                         f":alias/trust-anchor/{alias}"), f"aliasArn was {alias_arn!r}"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "rolesanywhere.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        "Condition": {"ArnEquals": {"aws:SourceArn": [holder["trustAnchorArn"],
                                                      successor["trustAnchorArn"]]}},
    }]}
    role_name = ctx.unique_name("sim2real-ra-alias-role-")
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": "alias-move"}])["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    profile = ra.create_profile(
        name=ctx.unique_name("sim2real-ra-alias-prof-"), aliasName=alias, enabled=True,
        roleArns=[role["Arn"]], tags=_LABEL,
    )["profile"]
    ctx.on_cleanup(_teardown(lambda i=profile["profileId"]: ra.delete_profile(profileId=i),
                             "ResourceNotFoundException"))
    assert _ID.fullmatch(profile["profileId"]), "profileId is not a UUID"
    profile_alias_arn = profile["aliasArn"]
    assert profile_alias_arn.endswith(f":alias/profile/{alias}"), (
        f"profile aliasArn was {profile_alias_arn!r}")

    def through_alias(leaf):
        return _session(ctx, leaf[0], leaf[1], alias_arn, profile_alias_arn, role["Arn"])

    # A new role's trust policy and a new alias reach CreateSession after a short delay.
    status, _, body = _until(ctx, lambda: through_alias(old_leaf), lambda r: r[0] == 201,
                             "the alias holder's CA never vended a session")
    creds = body["credentialSet"][0]["credentials"]
    sts = ctx.client("sts", creds={"aws_access_key_id": creds["accessKeyId"],
                                   "aws_secret_access_key": creds["secretAccessKey"],
                                   "aws_session_token": creds["sessionToken"]})
    caller = sts.get_caller_identity()["Arn"]
    assert f":assumed-role/{role_name}/" in caller, f"session resolved to {caller!r}"

    refused_before = through_alias(new_leaf)
    assert refused_before == _UNTRUSTED, (
        f"a CA the alias holder does not anchor was answered {refused_before!r}")

    cleared = ra.update_trust_anchor(trustAnchorId=holder["trustAnchorId"],
                                     aliasName="")["trustAnchor"]
    assert cleared.get("aliasName") is None and cleared.get("aliasArn") is None, (
        f"removing the alias left {cleared.get('aliasName')!r} / {cleared.get('aliasArn')!r}")
    assert cleared.get("previousAliasName") == alias, (
        f"previousAliasName was {cleared.get('previousAliasName')!r}")
    moved = ra.update_trust_anchor(trustAnchorId=successor["trustAnchorId"],
                                   aliasName=alias)["trustAnchor"]
    assert moved.get("aliasArn") == alias_arn, f"moved alias ARN was {moved.get('aliasArn')!r}"
    assert moved.get("previousAliasName") is None, (
        f"a first alias reported previousAliasName {moved.get('previousAliasName')!r}")

    # The documentation allows a short delay before an alias change reaches requests.
    _until(ctx, lambda: _holder_of(ra, alias_arn), lambda r: r == successor["trustAnchorId"],
           "the alias ARN never resolved to its new holder")
    _until(ctx, lambda: through_alias(new_leaf), lambda r: r[0] == 201,
           "the new holder's CA was never accepted through the alias ARN")
    refused_after = _until(ctx, lambda: through_alias(old_leaf), lambda r: r[0] != 201,
                           "the previous holder's CA kept vending sessions through the alias ARN")
    assert refused_after == _UNTRUSTED, (
        f"the previous holder's CA was answered {refused_after!r} after the move")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
