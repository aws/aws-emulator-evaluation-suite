"""read-only-user-rereads-one-unchanged-secret-version-and-is-denied-put-secret-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-only-user-rereads-one-unchanged-secret-version-and-is-denied-put-secret-value"
GROUP = "read-retry-safety"
SERVICES = ["iam", "secretsmanager"]

# Codes a fresh access key or inline policy draws until IAM has propagated it.
_UNPROPAGATED = ("UnrecognizedClientException", "InvalidSignatureException",
                 "AccessDeniedException")
# The denial's shape: principal and secret ARN are run-specific, the action and reason are fixed.
_DENIAL_SHAPE = re.compile(
    r"User: arn:aws:iam::\d{12}:user/[\w+=,.@-]+ is not authorized to perform: "
    r"secretsmanager:PutSecretValue on resource: arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:"
    r"secret:[\w/+=.@-]+-[A-Za-z0-9]{6} because no identity-based policy allows the "
    r"secretsmanager:PutSecretValue action"
)


def _undo(fn, gone_code):
    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise
    return run_undo


def _denial(fn):
    """(code, message) of the refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the read-only user's write SUCCEEDED: {result!r}")


def _first_read(reader, arn):
    """GetSecretValue as the new user, retried with backoff while its key and policy propagate."""
    delay = 1.0
    for _ in range(10):
        try:
            return reader.get_secret_value(SecretId=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _UNPROPAGATED:
                raise
            last = exc.response["Error"]
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"the user's GetSecretValue never became permitted; last {last!r}")


def _converge(read, ready, what):
    """Re-read until ``ready(value)`` holds, at most 20 reads 1 s apart; raises naming the last."""
    value = read()
    for _ in range(19):
        if ready(value):
            return value
        time.sleep(1)
        value = read()
    if ready(value):
        return value
    raise AssertionError(f"{what} never converged; last read {value!r}")


def _view(resp):
    return (resp["VersionId"], resp["SecretString"], sorted(resp["VersionStages"]),
            resp["CreatedDate"])


def _staged(reader, arn, stage):
    """(VersionId, SecretString) at ``stage``, or the error code while the label is not visible."""
    try:
        got = reader.get_secret_value(SecretId=arn, VersionStage=stage)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return exc.response["Error"]["Code"]
    return got["VersionId"], got["SecretString"]


def _versions(sm, arn):
    found, token = {}, None
    while True:
        page = sm.list_secret_version_ids(SecretId=arn, **({"NextToken": token} if token else {}))
        found.update({v["VersionId"]: sorted(v["VersionStages"]) for v in page["Versions"]})
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A user granted only GetSecretValue reads one version identically on every retry and mints
    none; its PutSecretValue is denied, and it reads the next version only once one is put.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_GetSecretValue.html
    """
    iam = ctx.client("iam")
    sm = ctx.client("secretsmanager")
    secret_name = ctx.unique_name("rereads-")
    user = ctx.unique_name("reader-")

    first = sm.create_secret(Name=secret_name, SecretString=json.dumps({"rev": 1}),
                             Tags=[{"Key": "check", "Value": secret_name}])
    arn = first["ARN"]
    ctx.on_cleanup(_undo(lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
                         "ResourceNotFoundException"))

    iam.create_user(UserName=user, Tags=[{"Key": "check", "Value": user}])
    ctx.on_cleanup(_undo(lambda: iam.delete_user(UserName=user), "NoSuchEntity"))
    iam.put_user_policy(UserName=user, PolicyName="read-one-secret", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
                       "Resource": arn}],
    }))
    ctx.on_cleanup(_undo(lambda: iam.delete_user_policy(UserName=user, PolicyName="read-one-secret"),
                         "NoSuchEntity"))
    key = iam.create_access_key(UserName=user)["AccessKey"]
    key_id = key["AccessKeyId"]
    ctx.on_cleanup(_undo(lambda: iam.delete_access_key(UserName=user, AccessKeyId=key_id),
                         "NoSuchEntity"))
    reader = ctx.client("secretsmanager", creds={"aws_access_key_id": key_id,
                                                 "aws_secret_access_key": key["SecretAccessKey"]})

    reads = [_view(_first_read(reader, arn))]
    reads += [_view(reader.get_secret_value(SecretId=arn)) for _ in range(2)]
    want = (first["VersionId"], json.dumps({"rev": 1}), ["AWSCURRENT"])
    assert all(r[:3] == want for r in reads), f"three reads differed from {want!r}: {reads!r}"
    assert len({r[3] for r in reads}) == 1, f"one version reported several CreatedDates: {reads!r}"
    assert _versions(sm, arn) == {first["VersionId"]: ["AWSCURRENT"]}, (
        f"repeated reads changed the version list to {_versions(sm, arn)!r}"
    )

    denied = _denial(lambda: reader.put_secret_value(SecretId=arn,
                                                     SecretString=json.dumps({"rev": 2})))
    assert denied[0] == "AccessDeniedException", (
        f"the read-only user's PutSecretValue gave {denied!r}"
    )
    message = denied[1]
    assert message.startswith("User: arn:aws:iam::") and message.endswith(
        " because no identity-based policy allows the secretsmanager:PutSecretValue action"
    ), f"the denial message was {message!r}"
    assert _DENIAL_SHAPE.fullmatch(message), (
        f"the denial does not name a user, PutSecretValue and a secret ARN: {message!r}"
    )
    assert _versions(sm, arn) == {first["VersionId"]: ["AWSCURRENT"]}, (
        f"the denied write still changed the versions to {_versions(sm, arn)!r}"
    )

    second = sm.put_secret_value(SecretId=arn, SecretString=json.dumps({"rev": 2}))
    after = _converge(lambda: _view(reader.get_secret_value(SecretId=arn)),
                      lambda v: v[0] != first["VersionId"], "the user's read of the new version")
    assert after[:3] == (second["VersionId"], json.dumps({"rev": 2}), ["AWSCURRENT"]), (
        f"after the owner's put the user read {after!r}"
    )
    prior = _converge(lambda: _staged(reader, arn, "AWSPREVIOUS"),
                      lambda v: v == (first["VersionId"], want[1]), "the AWSPREVIOUS read")
    assert prior == (first["VersionId"], want[1]), f"AWSPREVIOUS read back {prior!r}"
    final = {first["VersionId"]: ["AWSPREVIOUS"], second["VersionId"]: ["AWSCURRENT"]}
    listed = _converge(lambda: _versions(sm, arn), lambda v: len(v) >= 2, "the version list")
    assert listed == final, f"after one put and the reads the versions were {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
