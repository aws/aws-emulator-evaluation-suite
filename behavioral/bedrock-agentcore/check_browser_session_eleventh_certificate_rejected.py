"""browser-session-eleventh-certificate-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "browser-session-eleventh-certificate-rejected"
GROUP = "browser"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.browser.v1"
_PER_SESSION = 10


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _authority(index: int) -> str:
    """A distinct PEM self-signed CA certificate, numbered so no two secrets hold the same one."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"limit root {index}")])
    issued = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=10)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(issued)
        .not_valid_after(issued + datetime.timedelta(days=14))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _refused(call):
    """(code, message) of a refused call; an accepted one raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but a session started: {answer.get('sessionId')!r}")


def _session_names(agc) -> set:
    names, token = set(), None
    for _ in range(20):
        page = agc.list_browser_sessions(browserIdentifier=_TOOL, **({"nextToken": token} if token else {}))
        names.update(item.get("name") for item in page["items"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBrowserSessions kept returning a nextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBrowserSession installs at most 10 session certificates: ten secrets start a READY
    session that reports all ten, and eleven are refused without starting one.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    arns = []
    for index in range(_PER_SESSION + 1):
        arn = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-agc-brlim-{index}-"),
            Description="sim2real- one of eleven browser session root CAs",
            SecretString=_authority(index),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        arns.append(arn)
    entries = [{"location": {"secretsManager": {"secretArn": a}}} for a in arns]

    def start(name: str, certs: list):
        answer = agc.start_browser_session(
            browserIdentifier=_TOOL, name=name, sessionTimeoutSeconds=300, certificates=certs
        )
        ctx.on_cleanup(_teardown(
            lambda s=answer["sessionId"]: agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=s),
            "ResourceNotFoundException",
        ))
        return answer["sessionId"]

    # At the limit: ten certificates are accepted and all ten are reported back.
    at_limit = start(ctx.unique_name("cert-ten-"), entries[:_PER_SESSION])
    deadline = time.monotonic() + 120
    while True:
        got = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=at_limit)
        if got["status"] == "READY" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["status"] == "READY", f"the ten-certificate session reads {got['status']!r}"
    assert got["certificates"] == entries[:_PER_SESSION], (
        f"the ten-certificate session reports {len(got.get('certificates') or [])} certificate(s)"
    )

    over_name = ctx.unique_name("cert-eleven-")
    code, message = _refused(lambda: start(over_name, entries))
    assert (code, message) == (
        "ValidationException",
        f"Number of certificates ({_PER_SESSION + 1}) exceeds the maximum allowed ({_PER_SESSION}), "
        f"You can add a maximum of {_PER_SESSION} certificates.",
    ), f"eleven certificates answered {(code, message)!r}"
    assert over_name not in _session_names(agc), "the refused request still left a session under its name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
