"""browser-session-certificate-secret-unreadable-by-caller-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "browser-session-certificate-secret-unreadable-by-caller-rejected"
GROUP = "browser"
SERVICES = ["bedrock-agentcore"]

_TOOL = "aws.browser.v1"
_SESSION_ACTIONS = [
    "bedrock-agentcore:StartBrowserSession",
    "bedrock-agentcore:GetBrowserSession",
    "bedrock-agentcore:StopBrowserSession",
]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ca_pem() -> str:
    """A PEM self-signed CA certificate, current for the next thirty days."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "caller-read root")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=30))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _refusal(call):
    """(code, message) of the refused call; an accepted call raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but a session started: {answer.get('sessionId')!r}")


def _policy(readable: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": _SESSION_ACTIONS, "Resource": "*"},
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": readable},
        ],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBrowserSession reads each certificate secret with the caller's own credentials: a caller
    that cannot read the secret is refused and gets no session, and the same call starts one
    once the caller's policy grants secretsmanager:GetSecretValue on it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/browser-root-ca-certificates.html
    """
    sm = ctx.client("secretsmanager")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    agc = ctx.client("bedrock-agentcore")
    pem = _ca_pem()

    def secret(label: str) -> str:
        arn = sm.create_secret(
            Name=ctx.unique_name(f"sim2real-agc-brrd-{label}-"),
            Description="sim2real- root CA read by the session caller",
            SecretString=pem,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ARN"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        return arn

    locked = secret("locked")
    open_ = secret("open")

    role = ctx.unique_name("sim2real-agc-brrd-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="session", PolicyDocument=_policy([open_]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="session"), "NoSuchEntity"
    ))

    session_name = "cert-reader"
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            break
        except ClientError as exc:
            # A new role's trust policy is honoured only once IAM has propagated it.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    caller = ctx.client("bedrock-agentcore", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    def start(arn: str, name: str):
        answer = caller.start_browser_session(
            browserIdentifier=_TOOL, name=name, sessionTimeoutSeconds=300,
            certificates=[{"location": {"secretsManager": {"secretArn": arn}}}],
        )
        ctx.on_cleanup(_teardown(
            lambda s=answer["sessionId"]: agc.stop_browser_session(browserIdentifier=_TOOL, sessionId=s),
            "ResourceNotFoundException",
        ))
        return answer

    def start_when_permitted(arn: str, name: str):
        """Start a session, waiting out propagation of the caller's policy (AccessDenied only)."""
        for attempt in range(10):
            try:
                return start(arn, name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                    raise
                time.sleep(min(2 ** attempt, 10))
        raise AssertionError("unreachable")

    # Positive control: the readable neighbour secret starts a session for this caller.
    control = start_when_permitted(open_, ctx.unique_name("cert-open-"))
    assert control["sessionId"], f"the readable secret started no session: {control!r}"

    refused_name = ctx.unique_name("cert-locked-")
    code, message = _refusal(lambda: start(locked, refused_name))
    caller_arn = f"arn:aws:sts::{ctx.account}:assumed-role/{role}/{session_name}"
    # The Secrets Manager denial is graded whole; the request id and attempt count it closes with are not.
    quoted, _, _ = message.partition(" (Service: SecretsManager, ")
    expected = (
        "ValidationException",
        "Failed to set up certificate. Validate your certificate config: Unexpected error fetching "
        f"certificate: {locked} [AccessDeniedException]. Check your certificate config in Secrets "
        f"Manager and provide a valid certificate. Reason: User: {caller_arn} is not authorized to "
        f"perform: secretsmanager:GetSecretValue on resource: {locked} because no identity-based "
        "policy allows the secretsmanager:GetSecretValue action",
    )
    assert (code, quoted) == expected, f"an unreadable secret answered {(code, message)!r}"

    listed = set()
    token = None
    for _ in range(20):
        page = agc.list_browser_sessions(browserIdentifier=_TOOL, **({"nextToken": token} if token else {}))
        listed.update(item.get("name") for item in page["items"])
        token = page.get("nextToken")
        if not token:
            break
    assert refused_name not in listed, "the refused request still left a session under its name"

    # Restore: grant the caller the locked secret too; the identical request now starts a session.
    iam.put_role_policy(RoleName=role, PolicyName="session", PolicyDocument=_policy([open_, locked]))
    restored = None
    for attempt in range(10):
        try:
            restored = start(locked, refused_name)
            break
        except ClientError as exc:
            # The widened policy takes effect once IAM propagates it; until then the read is refused.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    got = agc.get_browser_session(browserIdentifier=_TOOL, sessionId=restored["sessionId"])
    assert got["status"] == "READY", f"the restored request's session reads {got['status']!r}"
    assert got["certificates"] == [{"location": {"secretsManager": {"secretArn": locked}}}], (
        f"the restored session reports certificates {got.get('certificates')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
