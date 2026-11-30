"""code-interpreter-session-trusts-every-secret-held-root-ca."""
from __future__ import annotations

import datetime
import hashlib
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-session-trusts-every-secret-held-root-ca"
GROUP = "certificates"
SERVICES = ["bedrock-agentcore", "secretsmanager"]

# The AWS-managed code interpreter every account can start sessions on.
_INTERPRETER = "aws.codeinterpreter.v1"

# Runs inside the sandbox: lists which of the wanted SHA-256 DER fingerprints its trust store holds.
_SCAN = r"""
import base64, glob, hashlib, json, os, re, ssl
want = set(json.loads(WANT))
paths = set()
vp = ssl.get_default_verify_paths()
for f in (vp.cafile, vp.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt",
          "/etc/pki/tls/certs/ca-bundle.crt"):
    if f and os.path.isfile(f):
        paths.add(os.path.realpath(f))
for d in (vp.capath, vp.openssl_capath, "/etc/ssl/certs"):
    if d and os.path.isdir(d):
        for f in glob.glob(os.path.join(d, "*")):
            if os.path.isfile(f):
                paths.add(os.path.realpath(f))
pem = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)
seen = set()
for f in sorted(paths):
    try:
        text = open(f, errors="ignore").read()
    except OSError:
        continue
    for m in pem.finditer(text):
        try:
            der = base64.b64decode("".join(m.group(1).split()))
        except ValueError:
            continue
        fp = hashlib.sha256(der).hexdigest()
        if fp in want:
            seen.add(fp)
print("TRUSTED=" + json.dumps(sorted(seen)))
"""


def _root_ca(common_name: str) -> tuple[str, str]:
    """A fresh self-signed CA certificate: its PEM text and its SHA-256 DER fingerprint."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return cert.public_bytes(serialization.Encoding.PEM).decode(), hashlib.sha256(der).hexdigest()


def _gone_ok(undo, *codes: str):
    """Cleanup that runs ``undo`` and tolerates only the named not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _stop_and_wait(agc, session_id: str) -> None:
    """Stop a session and wait until it reads TERMINATED, so its secrets outlive its use."""
    try:
        agc.stop_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    deadline = time.monotonic() + 20
    while True:
        got = agc.get_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id)
        if got["status"] == "TERMINATED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"session still {got['status']!r} 20 s after StopCodeInterpreterSession")
        time.sleep(2)


def _trusted(agc, session_id: str, fingerprints: list[str]) -> list[str]:
    """The subset of ``fingerprints`` the session's trust store holds, read from inside the sandbox."""
    code = f"WANT = {json.dumps(json.dumps(fingerprints))}\n" + _SCAN
    resp = agc.invoke_code_interpreter(
        codeInterpreterIdentifier=_INTERPRETER,
        sessionId=session_id,
        name="executeCode",
        arguments={"language": "python", "code": code},
    )
    out: list[str] = []
    failed = False
    for event in resp["stream"]:
        result = event.get("result") or {}
        failed = failed or bool(result.get("isError"))
        for block in result.get("content") or []:
            if block.get("text"):
                out.append(block["text"])
        sc = result.get("structuredContent") or {}
        for key in ("stdout", "stderr"):
            if sc.get(key):
                out.append(sc[key])
    text = "\n".join(out)
    assert not failed, f"the trust-store scan failed inside the sandbox: {text[-300:]!r}"
    lines = [ln for ln in text.splitlines() if ln.startswith("TRUSTED=")]
    assert lines, f"the trust-store scan printed no TRUSTED= line: {text[-300:]!r}"
    return json.loads(lines[-1][len("TRUSTED="):])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "plane:data",
    "dp:api",
)
def run(ctx) -> None:
    """A code interpreter session started with two certificate entries, each a Secrets Manager
    secret ARN, holds both root CAs in its own trust store; a twin session without them holds none.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    arns: list[str] = []
    prints: list[str] = []
    for label in ("alpha", "beta"):
        name = ctx.unique_name(f"sim2real-xsvc-ca-{label}-")
        pem, fp = _root_ca(f"{name} root")
        made = sm.create_secret(
            Name=name,
            Description="sim2real- root CA for a code interpreter session",
            SecretString=pem,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        arn = made["ARN"]
        ctx.on_cleanup(
            _gone_ok(
                lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
                "ResourceNotFoundException",
            )
        )
        arns.append(arn)
        prints.append(fp)
    assert prints[0] != prints[1], "two freshly generated CAs share one fingerprint"

    control = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER,
        name=ctx.unique_name("sim2real-xsvc-ci-plain-"),
        sessionTimeoutSeconds=900,
    )["sessionId"]
    ctx.on_cleanup(lambda s=control: _stop_and_wait(agc, s))

    with_cas = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER,
        name=ctx.unique_name("sim2real-xsvc-ci-cas-"),
        sessionTimeoutSeconds=900,
        certificates=[{"location": {"secretsManager": {"secretArn": a}}} for a in arns],
    )["sessionId"]
    ctx.on_cleanup(lambda s=with_cas: _stop_and_wait(agc, s))

    state = agc.get_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER, sessionId=with_cas)
    assert state["status"] == "READY", f"the session with certificates reads {state['status']!r}, not READY"

    installed = _trusted(agc, with_cas, prints)
    assert installed == sorted(prints), (
        f"the session started with both secrets trusts {len(installed)} of the 2 root CAs "
        f"(missing {sorted(set(prints) - set(installed))!r})"
    )

    plain = _trusted(agc, control, prints)
    assert plain == [], f"a session started without certificates trusts {len(plain)} of the 2 root CAs"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
