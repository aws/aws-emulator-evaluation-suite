"""code-interpreter-session-not-yet-valid-certificate-rejected."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-interpreter-session-not-yet-valid-certificate-rejected"
GROUP = "certificates"
SERVICES = ["bedrock-agentcore", "secretsmanager"]

# The AWS-managed code interpreter every account can start sessions on.
_CI = "aws.codeinterpreter.v1"


def _ca_pem(label: str, valid_from: datetime.datetime, valid_to: datetime.datetime) -> str:
    """PEM of a new self-signed root whose validity window is ``valid_from``..``valid_to``."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    pk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    who = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "sim2real"),
                     x509.NameAttribute(NameOID.COMMON_NAME, label)])
    crt = (
        x509.CertificateBuilder()
        .subject_name(who)
        .issuer_name(who)
        .public_key(pk.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from)
        .not_valid_after(valid_to)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(pk, hashes.SHA256())
    )
    return crt.public_bytes(serialization.Encoding.PEM).decode()


def _expect_refusal(fn) -> tuple[str, str]:
    """(code, message) from ``fn``'s ClientError; ``fn`` succeeding fails the check."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"StartCodeInterpreterSession was expected to refuse, but returned {res!r}")


def _delete_secret(sm, arn: str) -> None:
    try:
        sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _close(agc, session_id: str) -> None:
    """Stop the session and read it until TERMINATED, so its secret outlives it."""
    try:
        agc.stop_code_interpreter_session(codeInterpreterIdentifier=_CI, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "ConflictException"):
            raise
    for _ in range(10):
        state = agc.get_code_interpreter_session(codeInterpreterIdentifier=_CI, sessionId=session_id)["status"]
        if state == "TERMINATED":
            return
        time.sleep(2)
    raise AssertionError(f"code interpreter session still {state!r} after stopping it")


def _names_listed(agc, wanted: set[str]) -> set[str]:
    """The members of ``wanted`` that ListCodeInterpreterSessions shows on a READY session."""
    hits: set[str] = set()
    token = None
    for _ in range(20):
        args = {"codeInterpreterIdentifier": _CI, "status": "READY", "maxResults": 100}
        if token:
            args["nextToken"] = token
        page = agc.list_code_interpreter_sessions(**args)
        hits |= {i.get("name") for i in page["items"]} & wanted
        token = page.get("nextToken")
        if not token:
            return hits
    return hits


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StartCodeInterpreterSession refuses a certificate secret whose CA is not valid yet, quoting its
    notBefore; a current CA in a sibling secret starts a session, and so does the refused request
    once PutSecretValue stores a current CA in its secret."""
    sm = ctx.client("secretsmanager")
    agc = ctx.client("bedrock-agentcore")

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    begins = (now + datetime.timedelta(days=3)).replace(second=23)
    current = (now - datetime.timedelta(hours=1), now + datetime.timedelta(days=2))

    arns = {}
    for role, pem in (
        ("early", _ca_pem("early root", begins, begins + datetime.timedelta(days=30))),
        ("ok", _ca_pem("current root", *current)),
    ):
        arn = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-xsvc-cinyv-{role}-"),
            Description="sim2real- root CA for a code interpreter session",
            SecretString=pem,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ARN"]
        ctx.on_cleanup(lambda a=arn: _delete_secret(sm, a))
        arns[role] = arn

    def begin(name: str, arn: str):
        return agc.start_code_interpreter_session(
            codeInterpreterIdentifier=_CI,
            name=name,
            sessionTimeoutSeconds=600,
            certificates=[{"location": {"secretsManager": {"secretArn": arn}}}],
        )

    ok_name = ctx.unique_name("sim2real-xsvc-cinyv-a-")
    ok_session = begin(ok_name, arns["ok"])["sessionId"]
    ctx.on_cleanup(lambda s=ok_session: _close(agc, s))

    early_name = ctx.unique_name("sim2real-xsvc-cinyv-b-")
    code, message = _expect_refusal(lambda: begin(early_name, arns["early"]))
    # The fixed wording and the quoted notBefore lead the message; the early secret's ARN is its last word.
    wording, named = message.rsplit(" ", 1)
    assert (code, wording) == (
        "ValidationException",
        "Failed to set up certificate. Validate your certificate config: Certificate is not yet valid. "
        f"Valid from: {begins.strftime('%Y-%m-%dT%H:%M:%SZ')}. Certificate:",
    ), f"a CA whose notBefore lies ahead answered {code!r} {message!r}"
    assert arns["early"] in named, f"the refusal ends with {named!r} rather than the early secret's ARN"

    # Listing may trail the start; the control must show up before the refused name is judged.
    seen = _names_listed(agc, {ok_name, early_name})
    for _ in range(10):
        if ok_name in seen:
            break
        time.sleep(2)
        seen = _names_listed(agc, {ok_name, early_name})
    assert seen == {ok_name}, f"READY sessions carry {sorted(seen)!r}; only the control name belongs there"

    sm.put_secret_value(SecretId=arns["early"], SecretString=_ca_pem("renewed root", *current))
    fixed = None
    for attempt in range(8):
        try:
            fixed = begin(early_name, arns["early"])["sessionId"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(2)
    ctx.on_cleanup(lambda s=fixed: _close(agc, s))

    after = agc.get_code_interpreter_session(codeInterpreterIdentifier=_CI, sessionId=fixed)["status"]
    assert after == "READY", f"the request with a renewed CA produced a {after!r} session"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
