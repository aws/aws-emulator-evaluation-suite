"""browser-session-binary-certificate-secret-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-binary-certificate-secret-rejected"
GROUP = "browser-certificates"
SERVICES = ["bedrock-agentcore"]

#: The AWS-managed browser tool every account can start sessions on.
_TOOL = "aws.browser.v1"

#: The documented form of a browser session id.
_SESSION_ID = re.compile(r"[0-9a-zA-Z]{1,40}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ca_pem() -> str:
    """PEM text of a self-signed CA certificate valid from five minutes ago for twelve hours."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Binary secret test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(hours=12))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _stop(agc, session_id: str) -> None:
    """Stop one session and wait until it reads TERMINATED, so its secret outlives it."""
    try:
        agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + 60
    while time.monotonic() < until:
        if agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)["status"] == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError("a browser session did not reach TERMINATED within 60 s of its stop")


def _ready_names(agc, wanted: set[str]) -> set[str]:
    """Which of ``wanted`` name a READY session on the tool, over every page."""
    seen: set[str] = set()
    token = None
    for _ in range(25):
        kw = {"browserIdentifier": _TOOL, "status": "READY", "maxResults": 50}
        if token:
            kw["nextToken"] = token
        page = agc.list_browser_sessions(**kw)
        seen |= {item.get("name") for item in page["items"]} & wanted
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError("ListBrowserSessions kept returning a nextToken after 25 pages")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A root CA held as a secret's binary value is refused and starts no session, while the same
    PEM held as the secret's string value starts one; a session reads certificates as strings only.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")
    pem = _ca_pem()

    held: dict[str, str] = {}
    for form, value in (("string", {"SecretString": pem}), ("binary", {"SecretBinary": pem.encode()})):
        name = ctx.unique_name(f"sim2real-brbin-{form}-")
        arn = sm.create_secret(Name=name, Description="Root CA for a browser session", **value)["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException"))
        shape = rf"arn:aws:secretsmanager:{ctx.region}:{ctx.account}:secret:{re.escape(name)}-[A-Za-z0-9]{{6}}"
        assert re.fullmatch(shape, arn), f"CreateSecret returned an ARN of unexpected shape ({len(arn)} chars)"
        held[form] = arn

    def start(name: str, arn: str):
        return agc.start_browser_session(
            browserIdentifier=_TOOL, name=name, sessionTimeoutSeconds=900,
            certificates=[{"location": {"secretsManager": {"secretArn": arn}}}])

    ok_name = ctx.unique_name("binsecret-ok-")
    ok = start(ok_name, held["string"])["sessionId"]
    assert _SESSION_ID.fullmatch(ok), f"StartBrowserSession returned a {len(ok)}-character session id of unexpected shape"
    ctx.on_cleanup(lambda s=ok: _stop(agc, s))
    read = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=ok)
    assert read["status"] == "READY", f"the string-secret session reads {read['status']!r}"

    no_name = ctx.unique_name("binsecret-no-")
    try:
        accepted = start(no_name, held["binary"])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda s=accepted["sessionId"]: _stop(agc, s))
        raise AssertionError("a certificate held as a binary secret value started a session")
    # A secret with no string value reads to the session as a secret that holds no certificate.
    # The message names the refused secret by its ARN, which differs per run: grade it as a token.
    code, message = got
    graded = (code, message.replace(held["binary"], "<secret-arn>"))
    assert graded == ("ValidationException",
                      "Failed to set up certificate. Validate your certificate config: Certificate "
                      "secret not found in Secrets Manager: <secret-arn>"), (
        f"a binary-valued certificate secret was answered {graded!r}")

    # The listing may trail a start: wait for the control session, then judge the refused name.
    until = time.monotonic() + 30
    listed = _ready_names(agc, {ok_name, no_name})
    while ok_name not in listed and time.monotonic() < until:
        time.sleep(2)
        listed = _ready_names(agc, {ok_name, no_name})
    assert listed == {ok_name}, (
        f"READY sessions carry {sorted(listed)!r} of the two names; expected only the string-secret one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
