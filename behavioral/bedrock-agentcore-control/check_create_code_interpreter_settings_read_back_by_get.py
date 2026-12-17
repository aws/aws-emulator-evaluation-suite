"""create-code-interpreter-settings-read-back-by-get."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from behavioral_harness import tags

CHECK = "create-code-interpreter-settings-read-back-by-get"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _root_ca_pem() -> str:
    """A self-signed root CA certificate, valid from a day ago for thirty days, as PEM."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sim2real test root")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _execution_role(ctx) -> str:
    """A role the code interpreter may assume, allowed only to write its own session logs."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-ci-exec-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    logs = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": [logs, f"{logs}:log-stream:*"],
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="session-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="session-logs"), "NoSuchEntity")
    )
    return arn


def _create(bac, kwargs):
    """CreateCodeInterpreter, retried while a just-created role is not yet assumable."""
    for attempt in range(8):
        try:
            return bac.create_code_interpreter(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    raise AssertionError("unreachable")


def _read_until(read, done, *, budget_s: float, what: str):
    """Read until ``done`` holds, backing off from 2 s; raise naming the last read on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in {budget_s}s, last read {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _missing(read) -> tuple:
    """(code, message) once ``read`` is refused; raises after 180 s of successful reads."""
    deadline = time.monotonic() + 180
    pause = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError("the resource was still readable 180s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetCodeInterpreter returns each setting CreateCodeInterpreter was given (name, description,
    execution role, network mode and a root CA certificate in Secrets Manager) as it was sent.
    """
    sm = ctx.client("secretsmanager")
    bac = ctx.client("bedrock-agentcore-control")

    secret = sm.create_secret(
        Name=ctx.unique_name("sim2real-ci-root-ca-"),
        Description="sim2real root CA for a code interpreter",
        SecretString=_root_ca_pem(),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    secret_arn = secret["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    role_arn = _execution_role(ctx)

    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_ci_"))[:48]
    sent = {
        "name": name,
        "description": "sim2real interpreter trusting one private root",
        "executionRoleArn": role_arn,
        "networkConfiguration": {"networkMode": "SANDBOX"},
        "certificates": [{"location": {"secretsManager": {"secretArn": secret_arn}}}],
    }
    created = _create(bac, {**sent, "tags": {"sim2real": CHECK}})
    ci_id = created["codeInterpreterId"]
    ctx.on_cleanup(_teardown(
        lambda: bac.delete_code_interpreter(codeInterpreterId=ci_id), "ResourceNotFoundException"
    ))
    assert _ID.fullmatch(ci_id), f"codeInterpreterId of {len(ci_id)} chars is not a custom interpreter id"
    arn_prefix = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:code-interpreter-custom/"
    assert created["codeInterpreterArn"] == arn_prefix + ci_id, (
        "codeInterpreterArn is not this account's code-interpreter-custom ARN ending in the returned id"
    )

    got = _read_until(
        lambda: bac.get_code_interpreter(codeInterpreterId=ci_id),
        lambda r: r["status"] != "CREATING",
        budget_s=240, what="code interpreter leaving CREATING",
    )
    assert got["status"] == "READY", f"code interpreter settled in {got['status']!r}, not READY"
    differing = {k: (v, got.get(k)) for k, v in sent.items() if got.get(k) != v}
    assert not differing, f"GetCodeInterpreter changed what the create set: {differing!r}"
    assert got.get("filesystemConfigurations", []) == [], (
        f"a create with no file systems read back {got.get('filesystemConfigurations')!r}"
    )
    assert (got["codeInterpreterId"], got["codeInterpreterArn"], got["createdAt"]) == (
        ci_id, created["codeInterpreterArn"], created["createdAt"]
    ), "GetCodeInterpreter's id, ARN or createdAt differ from the create response"

    bac.delete_code_interpreter(codeInterpreterId=ci_id)
    code, message = _missing(lambda: bac.get_code_interpreter(codeInterpreterId=ci_id))
    assert code == "ResourceNotFoundException", f"a deleted code interpreter read back as {code!r}"
    assert message.replace(ci_id, "<id>") == "Code interpreter with ID <id> does not exist", (
        f"the not-found message for the deleted interpreter, its id elided, is {message.replace(ci_id, '<id>')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
