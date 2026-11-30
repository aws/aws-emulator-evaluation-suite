"""batch-get-secret-value-reports-the-session-tag-mismatched-secret-as-an-error-entry."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-reports-the-session-tag-mismatched-secret-as-an-error-entry"
GROUP = "abac"
SERVICES = ["iam", "secretsmanager", "sts"]

_KEY = "squad"
_TRIES = 10


def _gone(fn, *codes):
    """Run a delete; only the resource's own not-found codes mean it is already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _batch_once_granted(sm, ids, granted):
    """The batch answer once ``granted`` is served, waiting out session and policy propagation."""
    answer = {}
    for attempt in range(_TRIES):
        try:
            answer = sm.batch_get_secret_value(SecretIdList=ids)
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "UnrecognizedClientException") or attempt == _TRIES - 1:
                raise
        else:
            if any(v["ARN"] == granted for v in answer.get("SecretValues", [])):
                return answer
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError(f"the granted secret never appeared among the batch's values: {answer!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch read by a session whose tag matches only one of two secrets returns that secret's
    value and reports the other as a per-secret AccessDeniedException entry, without its value.
    """
    iam, sts, sm = ctx.client("iam"), ctx.client("sts"), ctx.client("secretsmanager")
    account = ctx.account
    mine, theirs = ctx.unique_name("red-"), ctx.unique_name("blue-")

    role = ctx.unique_name("sim2real-xsvc-abac-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "secretsmanager:BatchGetSecretValue", "Resource": "*"},
            {"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*",
             "Condition": {"StringEquals": {
                 f"aws:ResourceTag/{_KEY}": f"${{aws:PrincipalTag/{_KEY}}}"
             }}},
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="batch-own-squad", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_gone(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="batch-own-squad"), "NoSuchEntity"
    ))

    arns = {}
    for squad, value in ((mine, "red-token"), (theirs, "blue-token")):
        arn = sm.create_secret(
            Name=ctx.unique_name("sim2real-xsvc-batch-"),
            SecretString=value,
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _KEY, "Value": squad}],
        )["ARN"]
        ctx.on_cleanup(_gone(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        ))
        arns[squad] = arn

    for attempt in range(_TRIES):
        try:
            creds = sts.assume_role(
                RoleArn=role_arn, RoleSessionName="red-batch",
                Tags=[{"Key": _KEY, "Value": mine}], DurationSeconds=900,
            )["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == _TRIES - 1:
                raise
            time.sleep(min(2 ** attempt, 8))
    reader = ctx.client("secretsmanager", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    answer = _batch_once_granted(reader, [arns[mine], arns[theirs]], arns[mine])
    values = {v["ARN"]: v.get("SecretString") for v in answer["SecretValues"]}
    assert values == {arns[mine]: "red-token"}, (
        f"the batch returned values for {len(values)} secret(s): {sorted(values.values())!r}"
    )
    errors = [
        (e.get("SecretId"), e.get("ErrorCode"), e.get("Message")) for e in answer.get("Errors", [])
    ]
    expected = (
        arns[theirs],
        "AccessDeniedException",
        f"User: arn:aws:sts::{account}:assumed-role/{role}/red-batch is not authorized to perform: "
        f"secretsmanager:GetSecretValue on resource: {arns[theirs]} because no identity-based "
        "policy allows the secretsmanager:GetSecretValue action",
    )
    assert errors == [expected], f"the batch reported errors {errors!r}"

    # The denied secret is intact: its owner still reads the value the session was refused.
    held = sm.get_secret_value(SecretId=arns[theirs])["SecretString"]
    assert held == "blue-token", f"the denied secret now holds {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
