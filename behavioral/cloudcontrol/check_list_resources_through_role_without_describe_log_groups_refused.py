"""list-resources-through-role-without-describe-log-groups-refused."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-through-role-without-describe-log-groups-refused"
GROUP = "permissions"
SERVICES = ["cloudcontrol"]

LOG_GROUP = "AWS::Logs::LogGroup"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# The handler relays the Logs refusal, which names the role session, the Logs request id and the
# SDK attempt count; each is captured in its shape and the whole message is then compared.
RELAYED = re.compile(
    rf"assumed-role/[^/]+/({UUID}) is not authorized.*Request ID: ({UUID})\) "
    rf"\(SDK Attempt Count: ([1-9][0-9]?)\) \(HandlerErrorCode: InvalidRequest, "
    rf"RequestToken: ({UUID})\)$"
)
TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
# The list handler needs logs:DescribeLogGroups and logs:ListTagsForResource; the role starts
# with the second only.
LIST_TAGS_ONLY = ["logs:ListTagsForResource"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _allow(actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


def _remove_role(iam, name: str) -> None:
    for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=policy)
    iam.delete_role(RoleName=name)


def _not_ready(exc: ClientError, granting: bool) -> bool:
    """The new role cannot be assumed yet, or (after a grant) still answers with the old policy."""
    code = exc.response["Error"]["Code"]
    message = exc.response["Error"].get("Message", "")
    if code == "InvalidCredentialsException" or "assume role" in message.lower():
        return True
    return granting and code == "InvalidRequestException" and "not authorized" in message


def _list_names(cc, role_arn: str, *, granting: bool = False) -> set[str]:
    """Every LogGroup identifier ListResources pages through as ``role_arn``."""
    delay = 2.0
    for attempt in range(10):
        try:
            names: set[str] = set()
            pages = cc.get_paginator("list_resources").paginate(
                TypeName=LOG_GROUP, RoleArn=role_arn
            )
            for page in pages:
                names.update(d["Identifier"] for d in page["ResourceDescriptions"])
            return names
        except ClientError as exc:
            if not _not_ready(exc, granting) or attempt == 9:
                raise
        # IAM propagation of a new role or policy exposes no condition to poll.
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _refused(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the listing to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResources through a RoleArn lists with that role's permissions: lacking
    logs:DescribeLogGroups it is refused, and once granted the same listing names the group.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-operations-list.html
    """
    cc = ctx.client("cloudcontrol")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-cclist-")

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))

    role = ctx.unique_name("sim2real-cclist-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="list", PolicyDocument=_allow(LIST_TAGS_ONLY))

    code, message = _refused(lambda: _list_names(cc, role_arn))
    parts = RELAYED.search(message)
    assert parts, f"the refusal message {message!r} does not relay the Logs denial"
    session, request_id, attempts, token = parts.groups()
    expected = (
        f"{LOG_GROUP} Handler returned status FAILED: User: arn:aws:sts::{ctx.account}:"
        f"assumed-role/{role}/{session} is not authorized to perform: logs:DescribeLogGroups on "
        f"resource: arn:aws:logs:{ctx.region}:{ctx.account}:log-group::log-stream: because no "
        f"identity-based policy allows the logs:DescribeLogGroups action (Service: "
        f"CloudWatchLogs, Status Code: 400, Request ID: {request_id}) (SDK Attempt Count: "
        f"{attempts}) (HandlerErrorCode: InvalidRequest, RequestToken: {token})"
    )
    assert (code, message) == ("InvalidRequestException", expected), (
        f"the role's listing was refused with {(code, message)!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="list",
        PolicyDocument=_allow(LIST_TAGS_ONLY + ["logs:DescribeLogGroups"]),
    )
    listed = _list_names(cc, role_arn, granting=True)
    assert group in listed, (
        f"after the grant the role's listing of {len(listed)} log group(s) omits the check's own"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
