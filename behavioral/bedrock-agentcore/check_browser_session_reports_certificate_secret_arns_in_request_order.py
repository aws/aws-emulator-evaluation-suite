"""browser-session-reports-certificate-secret-arns-in-request-order."""
from __future__ import annotations

import datetime
import itertools
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "browser-session-reports-certificate-secret-arns-in-request-order"
GROUP = "browser"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.browser.v1"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _root_ca_pem(common_name: str) -> str:
    """A PEM self-signed CA certificate valid from an hour ago for thirty days."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _ready_session(agc, session_id: str, budget_s: float = 120.0) -> dict:
    """GetBrowserSession once the session reads READY; raise on TERMINATED or timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=session_id)
        if got["status"] == "READY":
            return got
        if got["status"] == "TERMINATED" or time.monotonic() > deadline:
            raise AssertionError(f"browser session read {got['status']!r}, expected READY")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """A browser session started with three root CA secrets reports each secretArn location on
    GetBrowserSession in the order given, and a session started without certificates reports none.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    arns = []
    for label in ("first", "second", "third"):
        arn = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-agc-brca-{label}-"),
            Description="sim2real- root CA for a browser session",
            SecretString=_root_ca_pem(f"{label} root"),
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        arns.append(arn)

    # A request order that differs from creation order, its reverse, and ARN order either way, so
    # an answer that re-sorts the certificates by any of them cannot match.
    shuffled = {tuple(arns), tuple(reversed(arns)), tuple(sorted(arns)), tuple(sorted(arns, reverse=True))}
    ordered = next(list(p) for p in itertools.permutations(arns) if p not in shuffled)
    entries = [{"location": {"secretsManager": {"secretArn": a}}} for a in ordered]

    def start(name: str, **extra) -> str:
        sid = agc.start_browser_session(
            browserIdentifier=_TOOL, name=name, sessionTimeoutSeconds=300, **extra
        )["sessionId"]
        ctx.on_cleanup(_teardown(
            lambda s=sid: agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=s),
            "ResourceNotFoundException",
        ))
        return sid

    with_ca = start(ctx.unique_name("cert-with-"), certificates=entries)
    without_ca = start(ctx.unique_name("cert-without-"))

    got = _ready_session(agc, with_ca)
    reported = [c["location"]["secretsManager"]["secretArn"] for c in got["certificates"]]
    assert reported == ordered, (
        f"GetBrowserSession reported {len(reported)} certificate location(s); "
        f"in request order: {reported == ordered}, as a set: {set(reported) == set(ordered)}"
    )
    assert got["certificates"] == entries, f"certificate entries read back as {got['certificates']!r}"

    bare = _ready_session(agc, without_ca)
    assert bare.get("certificates", []) == [], (
        f"a session started without certificates reports {bare.get('certificates')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
