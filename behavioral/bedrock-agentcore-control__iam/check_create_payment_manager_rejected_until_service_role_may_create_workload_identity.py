"""create-payment-manager-rejected-until-service-role-may-create-workload-identity."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-payment-manager-rejected-until-service-role-may-create-workload-identity"
GROUP = "authorization"
SERVICES = ["bedrock-agentcore-control", "iam"]

_PERMISSIONS = "manager-service-permissions"


def _result(fn) -> tuple:
    """``(None, None, value)`` when ``fn`` succeeds, else the AWS ``(code, message, None)``."""
    try:
        return None, None, fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message"), None


def _not_found_is_fine(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _service_permissions(region: str, account: str, manager: str, *, create: bool) -> str:
    """The documented base statements, with or without CreateWorkloadIdentity."""
    directory = f"arn:aws:bedrock-agentcore:{region}:{account}:workload-identity-directory/default"
    identity_actions = ["bedrock-agentcore:DeleteWorkloadIdentity"]
    if create:
        identity_actions.insert(0, "bedrock-agentcore:CreateWorkloadIdentity")
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WorkloadIdentityManagement",
                "Effect": "Allow",
                "Action": identity_actions,
                "Resource": [directory, f"{directory}/workload-identity/*"],
            },
            {
                "Sid": "WorkloadIdentityAccess",
                "Effect": "Allow",
                "Action": ["bedrock-agentcore:GetWorkloadAccessToken"],
                "Resource": [directory, f"{directory}/workload-identity/{manager}-*"],
            },
        ],
    })


def _ids_named(control, name: str) -> list[str]:
    """The ids of every listed payment manager called ``name``."""
    ids: list[str] = []
    token = None
    for _ in range(20):
        page = control.list_payment_managers(maxResults=100, **({"nextToken": token} if token else {}))
        ids.extend(m["paymentManagerId"] for m in page["paymentManagers"] if m["name"] == name)
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListPaymentManagers kept paginating past 20 pages")


def _drop_manager(control, manager_id: str, linked: dict) -> None:
    """Delete the manager and wait for its not-found, then its workload identity if one remains."""
    _not_found_is_fine(lambda: control.delete_payment_manager(paymentManagerId=manager_id),
                       "ResourceNotFoundException")
    limit = time.monotonic() + 50
    while True:
        try:
            control.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            break
        if time.monotonic() > limit:
            raise AssertionError(f"payment manager {manager_id} still readable 50s after delete")
        time.sleep(2)
    if linked.get("name"):
        _not_found_is_fine(lambda: control.delete_workload_identity(name=linked["name"]),
                           "ResourceNotFoundException")


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreatePaymentManager creates its workload identity as the service role, so a role without
    bedrock-agentcore:CreateWorkloadIdentity is refused and no manager exists; once the role's own
    policy grants it the identical call succeeds, and the role still holds only that policy.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-iam-roles.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    account, region = ctx.account, ctx.region

    manager = "sim2realcw" + "".join(c for c in ctx.unique_name("") if c.isalnum())[-16:]
    role = ctx.unique_name("sim2real-xsvc-pmcreate-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _not_found_is_fine(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName=_PERMISSIONS,
        PolicyDocument=_service_permissions(region, account, manager, create=False),
    )
    ctx.on_cleanup(lambda: _not_found_is_fine(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_PERMISSIONS), "NoSuchEntity"
    ))

    linked: dict = {}

    def create():
        made = control.create_payment_manager(
            name=manager, authorizerType="AWS_IAM", roleArn=role_arn
        )
        ctx.on_cleanup(lambda i=made["paymentManagerId"]: _drop_manager(control, i, linked))
        return made

    code, message, _ = _result(create)
    assert code == "AccessDeniedException", (
        f"CreatePaymentManager with a role lacking CreateWorkloadIdentity answered {code!r}, "
        "expected 'AccessDeniedException'"
    )
    # The identity named in the refusal is the manager's name plus a ten-character suffix the
    # service draws for each attempt.
    message = message or ""
    quoted = re.findall(r"workload identity '([^']*)'", message)
    attempted = quoted[0] if len(quoted) == 1 else ""
    assert re.fullmatch(rf"{manager}-[a-z0-9]{{10}}", attempted), (
        f"the refusal named workload identity {attempted!r}, expected {manager}- and 10 characters"
    )
    assert (
        message.startswith("Access denied while creating workload identity.")
        and "bedrock-agentcore:CreateWorkloadIdentity" in message
        and message.endswith(" denies it.")
    ), f"the refusal did not name bedrock-agentcore:CreateWorkloadIdentity: {message!r}"

    absent = _result(lambda: control.get_workload_identity(name=attempted))
    assert absent[0] == "ResourceNotFoundException", (
        f"the workload identity the refusal named answered {absent[0]!r} after the refusal, "
        f"expected 'ResourceNotFoundException'"
    )
    gone = absent[1] or ""
    assert gone.startswith("WorkloadIdentity with id ") and gone.endswith(" not found."), (
        f"the read of the workload identity the refusal named said {gone!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName=_PERMISSIONS,
        PolicyDocument=_service_permissions(region, account, manager, create=True),
    )
    pause = 2.0
    code, message, made = _result(create)
    for _ in range(7):
        if code != "AccessDeniedException":
            break
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
        code, message, made = _result(create)
    assert code is None, (
        f"the identical CreatePaymentManager after the grant answered {code!r}: {message!r}"
    )
    manager_id = made["paymentManagerId"]
    assert re.fullmatch(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", manager_id), (
        f"the payment manager id {manager_id!r} does not match its modelled pattern"
    )

    limit = time.monotonic() + 240
    while True:
        state = control.get_payment_manager(paymentManagerId=manager_id)
        if state["status"] != "CREATING" or time.monotonic() > limit:
            break
        time.sleep(2)
    assert state["status"] == "READY", f"the granted payment manager settled in {state['status']!r}"
    identity = state["workloadIdentityDetails"]["workloadIdentityArn"].rsplit("/", 1)[-1]
    linked["name"] = identity
    assert re.fullmatch(rf"{manager}-[a-z0-9]{{10}}", identity), (
        f"the manager's workload identity is named {identity!r}, expected {manager}- and 10 characters"
    )
    read = control.get_workload_identity(name=identity)
    assert read["name"] == identity, f"GetWorkloadIdentity returned name {read['name']!r}"
    # Once the granted manager lists, a manager the refused call had left behind would list too.
    deadline = time.monotonic() + 60
    listed = _ids_named(control, manager)
    while manager_id not in listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = _ids_named(control, manager)
    assert listed == [manager_id], (
        f"ListPaymentManagers holds {len(listed)} manager(s) named {manager!r}, expected only the "
        f"one the granted call created (listed: {manager_id in listed})"
    )

    inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
    attached = iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
    assert (inline, attached) == ([_PERMISSIONS], []), (
        f"after CreatePaymentManager the service role holds inline {inline!r} and attached "
        f"{[a['PolicyName'] for a in attached]!r}, expected only its own {_PERMISSIONS!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
