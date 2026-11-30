"""browser-session-expired-certificate-secret-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-expired-certificate-secret-rejected"
GROUP = "certificates"
SERVICES = ["bedrock-agentcore", "secretsmanager"]

# The AWS-managed browser every account can start sessions on.
_BROWSER = "aws.browser.v1"


def _self_signed(cn: str, starts: datetime.datetime, ends: datetime.datetime) -> str:
    """A self-signed CA certificate in PEM form, valid from ``starts`` to ``ends``."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    signer = ec.generate_private_key(ec.SECP256R1())
    dn = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    built = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(signer.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(starts)
        .not_valid_after(ends)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(signer, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.PEM).decode()


def _rejected(call) -> tuple[str, str]:
    """The code and message that refuse ``call``; raises if the call goes through."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"a refusal was expected, yet a session started: {answer.get('sessionId')!r}")


def _swallow_missing(fn):
    """Run ``fn`` in cleanup; only a missing secret counts as already deleted."""

    def _go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _go


def _terminate(agc, session_id: str) -> None:
    """Stop the session, then read it until TERMINATED so the secret is not deleted under it."""
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    until = time.monotonic() + 20
    status = None
    while time.monotonic() < until:
        status = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["status"]
        if status == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError(f"browser session never reached TERMINATED; last status {status!r}")


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StartBrowserSession reads the certificate from the secret its location names: a CA past its
    notAfter is refused quoting that instant, and after PutSecretValue stores a current CA in the
    same secret the identical request starts a READY session."""
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    # Seconds pinned to a non-zero value so the quoted instant has one spelling.
    lapsed_at = (now - datetime.timedelta(days=2)).replace(second=37)
    stale = _self_signed("lapsed root", lapsed_at - datetime.timedelta(days=30), lapsed_at)

    secret_arn = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-brexp-"),
        Description="sim2real- root CA referenced by a browser session",
        SecretString=stale,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(
        _swallow_missing(lambda a=secret_arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True))
    )
    entry = [{"location": {"secretsManager": {"secretArn": secret_arn}}}]
    session_name = ctx.unique_name("sim2real-xsvc-brexp-s-")

    def start():
        return agc.start_browser_session(
            browserIdentifier=_BROWSER, name=session_name, sessionTimeoutSeconds=600, certificates=entry
        )

    code, message = _rejected(start)
    quoted = lapsed_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    # The fixed wording and the quoted notAfter lead the message; the secret's ARN is its last word.
    wording, named = message.rsplit(" ", 1)
    assert (code, wording) == (
        "ValidationException",
        "Failed to set up certificate. Validate your certificate config: Certificate has expired on: "
        f"{quoted}. Renew your certificate and retry:",
    ), f"an expired CA answered {code!r} {message!r}"
    assert secret_arn in named, f"the refusal ends with {named!r} rather than the certificate secret's ARN"

    # The secret itself is intact: the refusal came from the certificate's dates, not the fetch.
    held = sm.get_secret_value(SecretId=secret_arn)["SecretString"]
    assert held == stale, "the secret no longer holds the CA it was created with"

    sm.put_secret_value(
        SecretId=secret_arn,
        SecretString=_self_signed("current root", now - datetime.timedelta(hours=1), now + datetime.timedelta(days=2)),
    )
    session_id = None
    for attempt in range(8):
        try:
            session_id = start()["sessionId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda s=session_id: _terminate(agc, s))

    read = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    assert (read["status"], read.get("name")) == ("READY", session_name), (
        f"the request with a current CA gave status {read['status']!r} and name {read.get('name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
