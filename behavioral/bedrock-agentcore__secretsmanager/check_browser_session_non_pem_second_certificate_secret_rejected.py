"""browser-session-non-pem-second-certificate-secret-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "browser-session-non-pem-second-certificate-secret-rejected"
GROUP = "certificates"
SERVICES = ["bedrock-agentcore", "secretsmanager"]

# The AWS-managed browser every account can start sessions on.
_BROWSER = "aws.browser.v1"


def _pem_ca(common_name: str) -> str:
    """PEM text of a fresh self-signed CA certificate valid from an hour ago for two days."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refused ``call``; a success is a failure of the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the start was expected to be refused but answered {sorted(got)!r}")


def _tolerating(undo, *codes: str):
    """Cleanup that runs ``undo`` and returns quietly only on the named not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _run


def _end_session(agc, session_id: str) -> None:
    """Stop a browser session and wait for TERMINATED before its secrets are deleted."""
    try:
        agc.stop_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    deadline = time.monotonic() + 20
    while True:
        status = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=session_id)["status"]
        if status == "TERMINATED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"browser session still {status!r} 20 s after StopBrowserSession")
        time.sleep(2)


def _listed_names(agc, names: set[str]) -> set[str]:
    """Which of ``names`` ListBrowserSessions reports on any READY session."""
    found: set[str] = set()
    token = None
    for _ in range(20):
        kw = {"browserIdentifier": _BROWSER, "status": "READY", "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = agc.list_browser_sessions(**kw)
        found |= {s.get("name") for s in page["items"]} & names
        token = page.get("nextToken")
        if not token:
            break
    return found


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StartBrowserSession fetches every certificate entry's secret: two distinct PEM CAs start a
    session, a second entry whose secret holds non-PEM text is refused naming that secret alone, and
    once the secret holds a PEM CA the identical request starts a session."""
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    arns: list[str] = []
    for label, value in (
        ("first", _pem_ca("first root")),
        ("second", "plain text, no certificate"),
        ("other", _pem_ca("other root")),
    ):
        made = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-xsvc-brca-{label}-"),
            Description="sim2real- certificate entry for a browser session",
            SecretString=value,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(
            _tolerating(
                lambda a=made["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
                "ResourceNotFoundException",
            )
        )
        arns.append(made["ARN"])
    first, second, other = arns

    def start(name: str, *entries: str):
        return agc.start_browser_session(
            browserIdentifier=_BROWSER,
            name=name,
            sessionTimeoutSeconds=600,
            certificates=[{"location": {"secretsManager": {"secretArn": a}}} for a in entries],
        )

    # Positive control: two entries naming two different PEM secrets are a legal request.
    control_name = ctx.unique_name("sim2real-xsvc-brs-ok-")
    control = start(control_name, first, other)["sessionId"]
    ctx.on_cleanup(lambda s=control: _end_session(agc, s))

    refused_name = ctx.unique_name("sim2real-xsvc-brs-no-")
    code, message = _refusal(lambda: start(refused_name, first, second))
    head = (
        "Failed to set up certificate. Validate your certificate config: Certificate content is not "
        "valid PEM/X.509 format: "
    )
    tail = ". Check your certificate format in Secrets Manager."
    assert code == "ValidationException", f"a non-PEM second entry answered code {code!r}"
    assert message.startswith(head) and message.endswith(tail), (
        f"a non-PEM second entry answered {message!r}; expected the PEM/X.509 format wording"
    )
    assert second in message, "the refusal does not name the secret holding non-PEM text"
    assert first not in message, "the refusal names the first entry, whose secret holds a valid CA"

    # The listing may trail the start: read until the control appears, then judge the refused name.
    deadline = time.monotonic() + 20
    while True:
        listed = _listed_names(agc, {control_name, refused_name})
        if control_name in listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == {control_name}, (
        f"READY sessions carry {sorted(listed)!r} of the control and refused names; expected only the control"
    )

    sm.put_secret_value(SecretId=second, SecretString=_pem_ca("second root"))
    restored = None
    for attempt in range(8):
        try:
            restored = start(refused_name, first, second)["sessionId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda s=restored: _end_session(agc, s))

    status = agc.get_browser_session(browserIdentifier=_BROWSER, sessionId=restored)["status"]
    assert status == "READY", f"the request with the repaired second entry gave a {status!r} session"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
