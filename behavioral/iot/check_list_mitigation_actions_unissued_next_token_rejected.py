"""list-mitigation-actions-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-mitigation-actions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iot"]

_ACTION_TYPE = "UPDATE_DEVICE_CERTIFICATE"
_UNISSUED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2UtdG9rZW4="


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam) -> str:
    """A role IoT may assume, allowed only to deactivate certificates."""
    name = ctx.unique_name("sim2real-mittok-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "iot.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "iot:UpdateCertificate", "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="deactivate", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deactivate"), "NoSuchEntity")
    )
    return arn


def _create_action(iot, name: str, role_arn: str) -> str:
    """Create the action, retrying a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return iot.create_mitigation_action(
                actionName=name,
                roleArn=role_arn,
                actionParams={"updateDeviceCertificateParams": {"action": "DEACTIVATE"}},
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["actionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {len(result.get('actionIdentifiers', []))} item(s)")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListMitigationActions refuses a nextToken it never issued, while the token it issued for the same
    filter continues the listing to an item the first page did not hold.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListMitigationActions.html
    """
    iot = ctx.client("iot")
    role_arn = _make_role(ctx, ctx.client("iam"))
    own: set[str] = set()
    for suffix in ("a", "b"):
        name = ctx.unique_name(f"sim2real-mittok-{suffix}-")[:128]
        _create_action(iot, name, role_arn)
        own.add(name)
        ctx.on_cleanup(
            _teardown(lambda n=name: iot.delete_mitigation_action(actionName=n), "ResourceNotFoundException")
        )

    first = iot.list_mitigation_actions(actionType=_ACTION_TYPE, maxResults=1)
    issued = first.get("nextToken")
    assert issued, f"a one-item page over at least {len(own)} actions carried no nextToken"
    first_names = {a["actionName"] for a in first["actionIdentifiers"]}
    following = iot.list_mitigation_actions(actionType=_ACTION_TYPE, maxResults=1, nextToken=issued)
    next_names = {a["actionName"] for a in following["actionIdentifiers"]}
    assert len(next_names) == 1 and not (next_names & first_names), (
        f"the issued token's page held {len(next_names)} item(s), overlapping the first: {bool(next_names & first_names)}"
    )

    got = _refusal(
        lambda: iot.list_mitigation_actions(actionType=_ACTION_TYPE, maxResults=1, nextToken=_UNISSUED)
    )
    assert got == ("InvalidRequestException", "Invalid NextToken"), f"an unissued nextToken gave {got!r}"

    again = iot.list_mitigation_actions(actionType=_ACTION_TYPE, maxResults=1, nextToken=issued)
    again_names = {a["actionName"] for a in again["actionIdentifiers"]}
    assert again_names == next_names, (
        f"after the refusal the issued token's page held {len(again_names)} item(s), "
        f"same as before: {again_names == next_names}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
