"""describe-parameters-scoped-to-a-parameter-arn-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-parameters-scoped-to-a-parameter-arn-denied"
GROUP = "iam-authorization"
SERVICES = ["iam", "ssm", "sts"]

# Answers a new role session gets until its policy and token reach SSM.
_SETTLING = {"AccessDeniedException", "UnrecognizedClientException"}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead.

    A new role session's token can briefly be unrecognized by SSM; that answer is retried.
    """
    for attempt in range(10):
        try:
            out = fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnrecognizedClientException" and attempt < 9:
                time.sleep(min(2 ** attempt, 8))
                continue
            return code, exc.response["Error"]["Message"]
        raise AssertionError(f"the call was expected to be refused but returned {out!r}")
    raise AssertionError("unreachable")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _make_role(ctx, iam, label: str, statement: dict) -> tuple[str, str]:
    """A role the caller's account may assume, holding one inline statement."""
    name = ctx.unique_name(f"sim2real-xsvc-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=name,
        PolicyName="reads",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="reads"), "NoSuchEntity"))
    return name, arn


def _ssm_as(ctx, sts, role_arn: str, session: str):
    """An SSM client signed with the role's session; a new role's trust can lag, so retry."""
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    return ctx.client("ssm", creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _once_allowed(fn):
    """``fn()`` after a fresh inline policy has taken effect: AccessDenied is retried, bounded."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _SETTLING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _described_names(client, name: str) -> list[str]:
    pages = client.get_paginator("describe_parameters").paginate(
        ParameterFilters=[{"Key": "Name", "Option": "Equals", "Values": [name]}])
    return [p["Name"] for page in pages for p in page["Parameters"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ssm:DescribeParameters has no resource type: allowed on one parameter ARN it is refused,
    though GetParameter on that ARN works; allowed on "*" it lists that parameter.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-setting-up.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    ssm = ctx.client("ssm")

    name = "/" + ctx.unique_name("sim2real-xsvc-descparam") + "/entry"
    ssm.put_parameter(Name=name, Value="listed-value", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    param_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{name}"

    scoped_name, scoped_arn = _make_role(ctx, iam, "dp-arn", {
        "Effect": "Allow",
        "Action": ["ssm:GetParameter", "ssm:DescribeParameters"],
        "Resource": param_arn,
    })
    star_name, star_arn = _make_role(ctx, iam, "dp-star", {
        "Effect": "Allow",
        "Action": "ssm:DescribeParameters",
        "Resource": "*",
    })

    session = ctx.unique_name("sim2real-xsvc-s-")
    scoped = _ssm_as(ctx, sts, scoped_arn, session)

    # Positive control on the same statement: the parameter ARN does authorize GetParameter.
    got = _once_allowed(lambda: scoped.get_parameter(Name=name))["Parameter"]
    assert got["Value"] == "listed-value", f"GetParameter under the scoped role returned {got!r}"

    code, message = _refusal(lambda: _described_names(scoped, name))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{scoped_name}/{session} is not "
        f"authorized to perform: ssm:DescribeParameters on resource: "
        f"arn:aws:ssm:{ctx.region}:{ctx.account}:* because no identity-based policy allows "
        "the ssm:DescribeParameters action",
    ), f"DescribeParameters allowed only on a parameter ARN answered {code!r}: {message!r}"

    # The twin role differs only in Resource "*", and lists the same parameter.
    star = _ssm_as(ctx, sts, star_arn, session)
    listed = _once_allowed(lambda: _described_names(star, name))
    assert listed == [name], f"DescribeParameters on Resource '*' listed {listed!r}, not [{name!r}]"

    code, message = _refusal(lambda: star.get_parameter(Name=name))
    assert (code, message) == (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{star_name}/{session} is not "
        f"authorized to perform: ssm:GetParameter on resource: {param_arn} because no "
        "identity-based policy allows the ssm:GetParameter action",
    ), f"DescribeParameters on '*' must not grant GetParameter; got {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
