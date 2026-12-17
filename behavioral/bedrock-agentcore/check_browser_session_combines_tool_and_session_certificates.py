"""browser-session-combines-tool-and-session-certificates."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "browser-session-combines-tool-and-session-certificates"
GROUP = "browser"
SERVICES = ["bedrock-agentcore"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ca(label: str) -> str:
    """A PEM self-signed root certificate labelled ``label``, valid for a week."""
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Root Authority"),
        x509.NameAttribute(NameOID.COMMON_NAME, label),
    ])
    begin = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(begin)
        .not_valid_after(begin + datetime.timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA384())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _browser_status(control, browser_id: str):
    try:
        return control.get_browser(browserId=browser_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_browser(control, browser_id: str, budget_s: float = 180.0) -> None:
    """Delete the browser and wait until it reads as gone, so its secrets outlive it."""
    control.delete_browser(browserId=browser_id)
    deadline = time.monotonic() + budget_s
    while True:
        status = _browser_status(control, browser_id)
        if status in (None, "DELETED"):
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"browser still {status!r} after its delete")
        time.sleep(2)


def _until(read, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never settled; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A session on a browser that carries a tool-level root CA gets that certificate ahead of
    the one it supplies at start, as GetBrowserSession reports, while GetBrowser keeps only its own.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    control = ctx.client("bedrock-agentcore-control")
    agc = ctx.client("bedrock-agentcore")

    def secret(label: str) -> dict:
        arn = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-agc-brtool-{label}-"),
            Description="sim2real- root CA layered onto a browser session",
            SecretString=_ca(f"{label} root"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        return {"location": {"secretsManager": {"secretArn": arn}}}

    tool_cert = secret("tool")
    session_cert = secret("session")

    name = "".join(ch for ch in ctx.unique_name("certToolBrowser") if ch.isalnum())[:48]
    browser_id = control.create_browser(
        name=name,
        networkConfiguration={"networkMode": "PUBLIC"},
        certificates=[tool_cert],
        tags={"sim2real": CHECK},
    )["browserId"]
    ctx.on_cleanup(_teardown(lambda: _drop_browser(control, browser_id), "ResourceNotFoundException"))
    tool = _until(
        lambda: control.get_browser(browserId=browser_id),
        lambda b: b["status"] in ("READY", "CREATE_FAILED"),
        "the browser",
    )
    assert tool["status"] == "READY", f"the browser reached {tool['status']!r}, expected READY"

    session_id = agc.start_browser_session(
        browserIdentifier=browser_id,
        name=ctx.unique_name("cert-layered-"),
        sessionTimeoutSeconds=300,
        certificates=[session_cert],
    )["sessionId"]
    ctx.on_cleanup(_teardown(
        lambda: agc.stop_browser_session(browserIdentifier=browser_id, sessionId=session_id),
        "ResourceNotFoundException",
    ))
    session = _until(
        lambda: agc.get_browser_session(browserIdentifier=browser_id, sessionId=session_id),
        lambda s: s["status"] in ("READY", "TERMINATED"),
        "the session",
    )
    assert session["status"] == "READY", f"the session reads {session['status']!r}, expected READY"
    assert session.get("certificates") == [tool_cert, session_cert], (
        f"the session reports {len(session.get('certificates') or [])} certificate(s); tool first: "
        f"{(session.get('certificates') or [None])[0] == tool_cert}"
    )

    again = control.get_browser(browserId=browser_id)
    assert again.get("certificates") == [tool_cert], (
        f"after a session started, the browser reports {len(again.get('certificates') or [])} certificate(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
