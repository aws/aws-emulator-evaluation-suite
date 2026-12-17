"""put-evaluations-denied-without-the-action-before-token-validation."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-evaluations-denied-without-the-action-before-token-validation"
GROUP = "authorization"
SERVICES = ["config", "iam"]

_ACTION = "config:PutEvaluations"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn):
    """(code, message) of a refused call; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {out!r}")


def _backoff(fn, retry_codes, attempts=9):
    """Call ``fn`` until it stops raising one of ``retry_codes`` (IAM and STS propagation)."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in retry_codes or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _drop_role(iam, name):
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _new_role(ctx, iam, prefix, principal):
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    return name, arn


def _allow(iam, role, actions):
    iam.put_role_policy(
        RoleName=role,
        PolicyName="evaluations",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
        }),
    )


def _session(ctx, sts, role_arn):
    assumed = _backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=ctx.unique_name("s-")),
        ("AccessDenied",),
    )
    creds = assumed["Credentials"]
    client = ctx.client("config", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return assumed["AssumedRoleUser"]["Arn"], client


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Without config:PutEvaluations a caller is refused AccessDeniedException before its result
    token is read; granted the action, the same token is refused InvalidResultTokenException.

    Reference: https://docs.aws.amazon.com/config/latest/APIReference/API_PutEvaluations.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    bogus_token = ctx.unique_name("not-a-result-token-")
    evaluations = [{
        "ComplianceResourceType": "AWS::::Account",
        "ComplianceResourceId": ctx.account,
        "ComplianceType": "COMPLIANT",
        "OrderingTimestamp": datetime.datetime.now(datetime.timezone.utc),
    }]

    writer, writer_arn = _new_role(
        ctx, iam, "sim2real-xsvc-pw-", {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    )
    _allow(iam, writer, [_ACTION])
    _, granted = _session(ctx, sts, writer_arn)
    tested = _backoff(
        lambda: granted.put_evaluations(Evaluations=evaluations, ResultToken=bogus_token, TestMode=True),
        ("AccessDeniedException",),
    )
    assert tested["FailedEvaluations"] == [], (
        f"a TestMode call with a well-formed evaluation reported failures {tested['FailedEvaluations']!r}"
    )
    code, message = _refusal(
        lambda: granted.put_evaluations(Evaluations=evaluations, ResultToken=bogus_token)
    )
    assert (code, message) == ("InvalidResultTokenException", "Result Token provided is invalid"), (
        f"a granted caller with an unissued token got {(code, message)!r}"
    )

    reader, reader_arn = _new_role(
        ctx, iam, "sim2real-xsvc-pr-", {"AWS": f"arn:aws:iam::{ctx.account}:root"}
    )
    _allow(iam, reader, ["config:DescribeConfigRules"])
    caller, ungranted = _session(ctx, sts, reader_arn)
    _backoff(lambda: ungranted.describe_config_rules(ConfigRuleNames=[]), ("AccessDeniedException",))
    expected = (
        f"User: {caller} is not authorized to perform: {_ACTION} because no identity-based "
        f"policy allows the {_ACTION} action"
    )
    for test_mode in (True, False):
        code, message = _refusal(lambda t=test_mode: ungranted.put_evaluations(
            Evaluations=evaluations, ResultToken=bogus_token, TestMode=t))
        assert (code, message) == ("AccessDeniedException", expected), (
            f"TestMode={test_mode} without {_ACTION} gave {(code, message)!r}, expected "
            f"{('AccessDeniedException', expected)!r}"
        )

    _allow(iam, reader, ["config:DescribeConfigRules", _ACTION])
    now = _backoff(
        lambda: ungranted.put_evaluations(Evaluations=evaluations, ResultToken=bogus_token, TestMode=True),
        ("AccessDeniedException",),
    )
    assert now["FailedEvaluations"] == [], (
        f"once granted the action the TestMode call reported failures {now['FailedEvaluations']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
