"""create-session-query-string-role-outside-profile-rejected."""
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
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "create-session-query-string-role-outside-profile-rejected"
GROUP = "native-protocol"
SERVICES = ["rolesanywhere"]

_SCHEME = "AWS4-X509-RSA-SHA256"
_ROLE_ARN = r"arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@-]+"
_ANCHOR_ARN = r"arn:aws[a-z-]*:rolesanywhere:[a-z0-9-]+:\d{12}:trust-anchor/[0-9a-f-]{36}"
_PROFILE_ARN = r"arn:aws[a-z-]*:rolesanywhere:[a-z0-9-]+:\d{12}:profile/[0-9a-f-]{36}"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _certificate(cn: str, signer_key=None, signer_name=None):
    """An RSA key and certificate: a self-signed CA without a signer, else a leaf it signs."""
    is_ca = signer_key is None
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    begins = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    usage = x509.KeyUsage(
        digital_signature=not is_ca,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=is_ca,
        crl_sign=is_ca,
        encipher_only=False,
        decipher_only=False,
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name if is_ca else signer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begins)
        .not_valid_after(begins + datetime.timedelta(hours=12))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True)
        .add_extension(usage, critical=True)
        .sign(key if is_ca else signer_key, hashes.SHA256())
    )
    return key, cert


def _tls(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _session(ctx, base_url: str, key, cert, query: dict) -> tuple:
    """POST /sessions with ``query`` as URI parameters and ``{}`` as the body, X.509-signed.

    Returns (status, x-amzn-ErrorType header, parsed JSON answer).
    """
    host = urllib.parse.urlparse(base_url).netloc
    qs = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(query.items())
    )
    body = b"{}"
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    der = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
    headers = {"content-type": "application/json", "host": host, "x-amz-date": when, "x-amz-x509": der}
    signed_names = ";".join(sorted(headers))
    canonical_headers = "".join(f"{h}:{headers[h]}\n" for h in sorted(headers))
    request_digest = hashlib.sha256(
        f"POST\n/sessions\n{qs}\n{canonical_headers}\n{signed_names}\n{hashlib.sha256(body).hexdigest()}".encode()
    ).hexdigest()
    scope = f"{when[:8]}/{ctx.region}/rolesanywhere/aws4_request"
    sig = key.sign(f"{_SCHEME}\n{when}\n{scope}\n{request_digest}".encode(), padding.PKCS1v15(), hashes.SHA256())
    req = urllib.request.Request(
        f"{base_url}/sessions?{qs}",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Amz-Date": when,
            "X-Amz-X509": der,
            "Authorization": (
                f"{_SCHEME} Credential={cert.serial_number}/{scope}, "
                f"SignedHeaders={signed_names}, Signature={sig.hex()}"
            ),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, "", json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        kind = (exc.headers.get("x-amzn-ErrorType") or "") if exc.headers else ""
        try:
            return exc.code, kind, json.loads(raw or b"{}")
        except ValueError:
            return exc.code, kind, {"unparsed": raw.decode("utf-8", "replace")[:300]}


def _until_trusted(ctx, send) -> tuple:
    """``send()`` until it is no longer refused while new IAM trust propagates (at most 10 tries)."""
    deadline = time.monotonic() + max(30.0, min(120.0, (ctx.time_left() or 300.0) - 90.0))
    pause = 1.0
    for _ in range(10):
        answer = send()
        if answer[0] != 403 or time.monotonic() + pause > deadline:
            return answer
        # IAM trust policy propagation exposes no condition to poll.
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    return answer


def _issued_role(ctx, answer: dict, label: str) -> str:
    """The role name STS reports for the single credential set in a 201 answer."""
    sets = answer.get("credentialSet") or []
    assert len(sets) == 1, f"{label}: expected one credentialSet entry, got {len(sets)}"
    creds = sets[0].get("credentials") or {}
    sts = ctx.client(
        "sts",
        creds={
            "aws_access_key_id": creds.get("accessKeyId", ""),
            "aws_secret_access_key": creds.get("secretAccessKey", ""),
            "aws_session_token": creds.get("sessionToken", ""),
        },
    )
    arn = sts.get_caller_identity()["Arn"]
    match = re.fullmatch(r"arn:aws[a-z-]*:sts::\d{12}:assumed-role/([\w+=,.@-]+)/[\w+=,.@-]+", arn)
    assert match, f"{label}: GetCallerIdentity returned a non assumed-role ARN: {arn!r}"
    return match.group(1)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A query-string roleArn the profile does not list is refused with no credentials, while a listed
    role succeeds; once the profile lists the role, the identical request vends its credentials.

    Reference: https://docs.aws.amazon.com/rolesanywhere/latest/userguide/authentication-create-session.html
    """
    root_key, root_cert = _certificate(ctx.unique_name("sim2real-rq-root-"))
    leaf_key, leaf_cert = _certificate(ctx.unique_name("sim2real-rq-leaf-"), root_key, root_cert.subject)

    iam = ctx.client("iam")
    trust = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "rolesanywhere.amazonaws.com"},
                    "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
                    "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
                }
            ],
        }
    )
    made = {}
    for which in ("listed", "unlisted"):
        role_name = ctx.unique_name(f"sim2real-rq-{which}-")
        role_arn = iam.create_role(
            RoleName=role_name, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
        )["Role"]["Arn"]
        ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
        assert re.fullmatch(_ROLE_ARN, role_arn), f"CreateRole returned an ARN of unexpected shape: {role_arn!r}"
        made[which] = (role_name, role_arn)

    ra = ctx.client("rolesanywhere")
    anchor = ra.create_trust_anchor(
        name=ctx.unique_name("sim2real-rq-anchor-"),
        source={
            "sourceType": "CERTIFICATE_BUNDLE",
            "sourceData": {"x509CertificateData": root_cert.public_bytes(serialization.Encoding.PEM).decode()},
        },
        enabled=True,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["trustAnchor"]
    ctx.on_cleanup(
        _teardown(lambda a=anchor["trustAnchorId"]: ra.delete_trust_anchor(trustAnchorId=a), "ResourceNotFoundException")
    )
    assert re.fullmatch(_ANCHOR_ARN, anchor["trustAnchorArn"]), (
        f"trustAnchorArn has unexpected shape: {anchor['trustAnchorArn']!r}"
    )

    profile = ra.create_profile(
        name=ctx.unique_name("sim2real-rq-profile-"),
        roleArns=[made["listed"][1]],
        enabled=True,
        tags=[{"key": "sim2real", "value": CHECK}],
    )["profile"]
    profile_id = profile["profileId"]
    ctx.on_cleanup(_teardown(lambda: ra.delete_profile(profileId=profile_id), "ResourceNotFoundException"))
    assert re.fullmatch(_PROFILE_ARN, profile["profileArn"]), (
        f"profileArn has unexpected shape: {profile['profileArn']!r}"
    )

    base_url = ctx.service_url(f"https://rolesanywhere.{ctx.region}.amazonaws.com")

    def query(which: str) -> dict:
        return {
            "profileArn": profile["profileArn"],
            "roleArn": made[which][1],
            "trustAnchorArn": anchor["trustAnchorArn"],
        }

    # Positive control: the listed role through the same query-string form.
    status, _, answer = _until_trusted(ctx, lambda: _session(ctx, base_url, leaf_key, leaf_cert, query("listed")))
    assert status == 201, f"listed role: expected HTTP 201, got {status} with {answer!r}"
    assert _issued_role(ctx, answer, "listed role") == made["listed"][0], "listed role: STS names another role"

    # The one break: a role the profile does not list.
    status, kind, answer = _session(ctx, base_url, leaf_key, leaf_cert, query("unlisted"))
    got = (status, kind.split(":", 1)[0], answer.get("message"))
    assert got == (403, "AccessDeniedException", "Requested Role isn't one of those listed in the Profile."), (
        f"unlisted role: expected 403 AccessDeniedException with the profile-membership message, got {got!r}"
    )
    assert "credentialSet" not in answer, f"unlisted role: the refusal still carried {sorted(answer)!r}"

    # Restore: the profile now lists the role, and the identical request vends its credentials.
    ra.update_profile(profileId=profile_id, roleArns=[made["listed"][1], made["unlisted"][1]])
    listed = ra.get_profile(profileId=profile_id)["profile"]["roleArns"]
    assert sorted(listed) == sorted([made["listed"][1], made["unlisted"][1]]), (
        f"GetProfile after UpdateProfile lists {len(listed)} role(s), expected both roles"
    )
    status, _, answer = _until_trusted(ctx, lambda: _session(ctx, base_url, leaf_key, leaf_cert, query("unlisted")))
    assert status == 201, f"role after it was listed: expected HTTP 201, got {status} with {answer!r}"
    assert _issued_role(ctx, answer, "role after it was listed") == made["unlisted"][0], (
        "role after it was listed: STS names another role"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
