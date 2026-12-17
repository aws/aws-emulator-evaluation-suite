"""code-interpreter-session-eleven-certificates-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-session-eleven-certificates-rejected"
GROUP = "code-interpreter-certificates"
SERVICES = ["bedrock-agentcore"]

#: The AWS-managed code interpreter every account can start sessions on.
_TOOL = "aws.codeinterpreter.v1"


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


def _root_ca(label: str) -> str:
    """A self-signed CA certificate in PEM form, valid from ten minutes ago for one day."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Root CA {label}")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=10))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _stop(agc, session_id: str) -> None:
    """Stop one session and wait until it reads TERMINATED, so its secrets outlive it."""
    try:
        agc.stop_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    until = time.monotonic() + 60
    while time.monotonic() < until:
        if agc.get_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=session_id)["status"] == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError("a code interpreter session did not reach TERMINATED within 60 s of its stop")


def _ready_names(agc, wanted: set[str]) -> set[str]:
    """Which of ``wanted`` name a READY session on the tool, over every page."""
    seen: set[str] = set()
    token = None
    for _ in range(25):
        kw = {"codeInterpreterIdentifier": _TOOL, "status": "READY", "maxResults": 50}
        if token:
            kw["nextToken"] = token
        page = agc.list_code_interpreter_sessions(**kw)
        seen |= {item.get("name") for item in page["items"]} & wanted
        token = page.get("nextToken")
        if not token:
            return seen
    raise AssertionError("ListCodeInterpreterSessions kept returning a nextToken after 25 pages")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A code interpreter session takes up to ten root CA certificates, each from its own secret, and keeps
    them in request order; an eleventh entry refuses the whole request and starts no session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    arns: list[str] = []
    for index in range(11):
        secret = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-cica{index:02d}-"),
            Description="Root CA for a code interpreter session",
            SecretString=_root_ca(f"entry {index}"),
        )["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=secret: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException"))
        arns.append(secret)

    def entries(chosen: list[str]) -> list[dict]:
        return [{"location": {"secretsManager": {"secretArn": a}}} for a in chosen]

    ten_name = ctx.unique_name("cica-ten-")
    started = agc.start_code_interpreter_session(codeInterpreterIdentifier=_TOOL, name=ten_name,
                                        sessionTimeoutSeconds=900, certificates=entries(arns[:10]))
    ten = started["sessionId"]
    assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", ten), (
        f"StartCodeInterpreterSession returned a {len(ten)}-character session id of unexpected shape")
    ctx.on_cleanup(lambda s=ten: _stop(agc, s))

    read = agc.get_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=ten)
    assert read["status"] == "READY", f"the ten-certificate session reads {read['status']!r}"
    held = [c["location"]["secretsManager"]["secretArn"] for c in read["certificates"]]
    assert held == arns[:10], (
        f"GetCodeInterpreterSession lists {len(held)} certificate secrets; expected the ten requested, in "
        f"request order (matches at positions {[i for i, a in enumerate(held) if i < 10 and a == arns[i]]!r})")

    eleven_name = ctx.unique_name("cica-eleven-")
    try:
        accepted = agc.start_code_interpreter_session(codeInterpreterIdentifier=_TOOL, name=eleven_name,
                                             sessionTimeoutSeconds=900, certificates=entries(arns))
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda s=accepted["sessionId"]: _stop(agc, s))
        raise AssertionError("a session request carrying eleven certificates was accepted")
    code, message = got
    assert code == "ValidationException", f"eleven certificate entries were answered {code!r}"
    assert message.startswith("Number of certificates (11) exceeds the maximum allowed (10)") and (
        message.endswith("You can add a maximum of 10 certificates.")), (
        f"eleven certificate entries were answered {message!r}")

    # The listing may trail a start: wait for the ten-certificate session, then judge the other.
    until = time.monotonic() + 30
    listed = _ready_names(agc, {ten_name, eleven_name})
    while ten_name not in listed and time.monotonic() < until:
        time.sleep(2)
        listed = _ready_names(agc, {ten_name, eleven_name})
    assert listed == {ten_name}, (
        f"READY sessions carry {sorted(listed)!r} of the two names; expected only the ten-certificate one")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
