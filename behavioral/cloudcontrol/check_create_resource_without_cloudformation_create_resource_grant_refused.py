"""create-resource-without-cloudformation-create-resource-grant-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-without-cloudformation-create-resource-grant-refused"
GROUP = "auth"
SERVICES = ["cloudcontrol", "iam", "logs", "sts"]

LOG_GROUP = "AWS::Logs::LogGroup"
SESSION = "sim2real-cc-caller"
# What both principals need to drive a log group through Cloud Control with their own session.
SHARED_ACTIONS = [
    "cloudformation:GetResource",
    "cloudformation:GetResourceRequestStatus",
    "logs:CreateLogGroup",
    "logs:DescribeLogGroups",
    "logs:PutRetentionPolicy",
    "logs:DeleteLogGroup",
    "logs:TagResource",
    "logs:TagLogGroup",
    "logs:ListTagsForResource",
    "logs:ListTagsLogGroup",
    "logs:GetDataProtectionPolicy",
    "logs:DescribeIndexPolicies",
    "logs:DescribeResourcePolicies",
]


def _guard(undo, *gone_codes):
    """A cleanup that runs ``undo`` and treats only ``gone_codes`` as already deleted."""

    def run_it():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_it


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, yet it returned {answer!r}")


def _make_role(ctx, iam, actions):
    """A role this account may assume, with one inline policy allowing ``actions``."""
    name = ctx.unique_name("sim2real-cc-grant-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="cc-caller", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_guard(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="cc-caller"), "NoSuchEntity"))
    return name, arn


def _with_backoff(call, retry_code, what):
    """``call()`` retried while a fresh role or policy answers ``retry_code``, at most 10 times."""
    delay = 1.0
    for _ in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code:
                raise
            last = exc
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{what} still answered {retry_code} after 10 attempts: {last!r}")


def _session_client(ctx, sts, role_arn):
    creds = _with_backoff(
        lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=SESSION)["Credentials"],
        "AccessDenied", "AssumeRole on a new role",
    )
    return ctx.client("cloudcontrol", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _finish(cc, token):
    """The request's terminal ProgressEvent, polled for at most 120 s."""
    deadline = time.monotonic() + 120
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in ("SUCCESS", "FAILED", "CANCEL_COMPLETE"):
            return event
        if time.monotonic() > deadline:
            raise AssertionError(f"request did not finish within 120 s: {event!r}")
        time.sleep(2)


def _desired(name):
    return json.dumps({"LogGroupName": name, "RetentionInDays": 1,
                       "Tags": [{"Key": "sim2real", "Value": CHECK}]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResource is authorized as cloudformation:CreateResource: a caller lacking that action is
    refused at once and nothing is created, while a twin caller holding it creates the same type.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    logs = ctx.client("logs")

    _, granted_arn = _make_role(ctx, iam, SHARED_ACTIONS + ["cloudformation:CreateResource"])
    denied_role, denied_arn = _make_role(ctx, iam, SHARED_ACTIONS)
    granted = _session_client(ctx, sts, granted_arn)
    denied = _session_client(ctx, sts, denied_arn)

    # Positive control: the twin holding cloudformation:CreateResource creates a log group.
    made = ctx.unique_name("sim2real-cc-granted-")
    ctx.on_cleanup(_guard(lambda: logs.delete_log_group(logGroupName=made),
                          "ResourceNotFoundException"))
    started = _with_backoff(
        lambda: granted.create_resource(TypeName=LOG_GROUP, DesiredState=_desired(made)),
        "AccessDeniedException", "CreateResource by the granted role",
    )
    done = _finish(granted, started["ProgressEvent"]["RequestToken"])
    assert (done["OperationStatus"], done.get("Identifier")) == ("SUCCESS", made), (
        f"the granted caller's create ended {done!r}, expected SUCCESS for {made!r}"
    )

    # The break: the same request from the caller without cloudformation:CreateResource.
    refused_name = ctx.unique_name("sim2real-cc-denied-")
    ctx.on_cleanup(_guard(lambda: logs.delete_log_group(logGroupName=refused_name),
                          "ResourceNotFoundException"))
    got = _refusal(lambda: denied.create_resource(
        TypeName=LOG_GROUP, DesiredState=_desired(refused_name)))
    want = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{denied_role}/{SESSION} is not authorized "
        f"to perform: cloudformation:CreateResource on resource: "
        f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:resource/* because no identity-based "
        f"policy allows the cloudformation:CreateResource action",
    )
    assert got == want, f"expected {want!r}, got {got!r}"

    found = logs.describe_log_groups(logGroupNamePrefix=refused_name)["logGroups"]
    assert [g["logGroupName"] for g in found] == [], (
        f"the refused create still made log group(s) {[g['logGroupName'] for g in found]!r}"
    )

    # The refused caller's session works: it reads the twin's log group through Cloud Control.
    read = _with_backoff(
        lambda: denied.get_resource(TypeName=LOG_GROUP, Identifier=made),
        "AccessDeniedException", "GetResource by the refused role",
    )["ResourceDescription"]
    model = json.loads(read["Properties"])
    assert (read["Identifier"], model.get("RetentionInDays")) == (made, 1), (
        f"GetResource by the refused caller read {read['Identifier']!r} with retention "
        f"{model.get('RetentionInDays')!r}, expected {made!r} with 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
