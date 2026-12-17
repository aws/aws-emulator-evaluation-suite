"""get-resource-through-role-without-describe-log-groups-refused."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-resource-through-role-without-describe-log-groups-refused"
GROUP = "permissions"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
TOKEN = re.compile(r"RequestToken: ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\)$")
TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
# The read handler's permissions in the type schema, less the one under test.
READ_WITHOUT_DESCRIBE = [
    "logs:ListTagsForResource",
    "logs:GetDataProtectionPolicy",
    "logs:DescribeIndexPolicies",
    "logs:DescribeResourcePolicies",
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


def _policy(actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


def _drop_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _role(ctx, iam, actions: list[str]) -> tuple[str, str]:
    name = ctx.unique_name("sim2real-ccread-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: _drop_role(iam, n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="read", PolicyDocument=_policy(actions))
    return name, arn


def _assuming(exc: ClientError) -> bool:
    """A role CloudFormation cannot assume yet: IAM propagation, not the answer under test."""
    code = exc.response["Error"]["Code"]
    message = exc.response["Error"].get("Message", "")
    return code == "InvalidCredentialsException" or "assume role" in message.lower()


def _get(cc, name: str, role_arn: str, *, granting: bool = False):
    """GetResource through ``role_arn``, retrying while the new role or its new grant propagates."""
    delay = 2.0
    for attempt in range(10):
        try:
            return cc.get_resource(TypeName=LOG_GROUP, Identifier=name, RoleArn=role_arn)
        except ClientError as exc:
            pending = _assuming(exc) or (
                granting and exc.response["Error"]["Code"] == "AccessDeniedException"
            )
            if not pending or attempt == 9:
                raise
        # IAM propagation of a new role exposes no condition to poll.
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the read to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetResource through a RoleArn reads with that role: without logs:DescribeLogGroups the
    read is refused, and the identical call succeeds once the role is granted it.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations.html
    """
    cc = ctx.client("cloudcontrol")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-ccread-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.put_retention_policy(logGroupName=group, retentionInDays=1)

    own = cc.get_resource(TypeName=LOG_GROUP, Identifier=group)["ResourceDescription"]
    assert own["Identifier"] == group, f"the caller's own read names {own['Identifier']!r}"

    role, role_arn = _role(ctx, iam, READ_WITHOUT_DESCRIBE)
    code, message = _refusal(lambda: _get(cc, group, role_arn))
    token = TOKEN.search(message)
    assert token, f"the refusal message {message!r} carries no RequestToken in UUID form"
    expected = (
        f"{LOG_GROUP} Handler returned status FAILED: Access denied for operation "
        f"'logs:DescribeLogGroups'. (HandlerErrorCode: AccessDenied, RequestToken: "
        f"{token.group(1)})"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"the role's read was refused with {(code, message)!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="read",
        PolicyDocument=_policy(READ_WITHOUT_DESCRIBE + ["logs:DescribeLogGroups"]),
    )
    granted = _get(cc, group, role_arn, granting=True)["ResourceDescription"]
    model = json.loads(granted["Properties"])
    assert (granted["Identifier"], model.get("LogGroupName"), model.get("RetentionInDays")) == (
        group, group, 1,
    ), f"after the grant the role reads {granted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
