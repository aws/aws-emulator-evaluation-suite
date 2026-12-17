"""list-payment-managers-pages-own-managers-until-deleted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-payment-managers-pages-own-managers-until-deleted"
GROUP = "listing"
SERVICES = ["bedrock-agentcore-control"]
# Output pattern of paymentManagerId in the service model.
_MANAGER_ID = re.compile(r"(?:[0-9a-z]-?){1,100}-[0-9a-z]{10}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPaymentManagers paged one at a time returns both managers the caller made, each summary
    matching its own create; once one is deleted the listing drops it and keeps the other.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListPaymentManagers.html
    """
    control = ctx.client("bedrock-agentcore-control")
    role_arn = _service_role(ctx)

    made = {}
    for label in ("Kept", "Dropped"):
        name = "".join(ch for ch in ctx.unique_name(f"sim2realList{label}") if ch.isalnum())[:48]
        created = _create_manager(control, name, role_arn)
        manager_id = created["paymentManagerId"]
        ctx.on_cleanup(lambda mid=manager_id: _delete_manager(control, mid))
        assert _MANAGER_ID.fullmatch(manager_id), (
            f"{label} paymentManagerId ({len(manager_id)} chars) breaks its modeled pattern"
        )
        made[label] = (manager_id, name)
    kept_id, kept_name = made["Kept"]
    dropped_id, dropped_name = made["Dropped"]
    for manager_id, _ in made.values():
        _wait_ready(control, manager_id)

    listed = _poll_listing(control, lambda seen: {kept_id, dropped_id} <= set(seen))
    for manager_id, name in made.values():
        summary = listed[manager_id]
        got = (summary["name"], summary["authorizerType"], summary["roleArn"])
        assert got == (name, "AWS_IAM", role_arn), (
            f"summary for a created manager reads (name, authorizerType, roleArn)={got!r}"
        )

    _delete_manager(control, dropped_id)
    after = _poll_listing(control, lambda seen: dropped_id not in seen)
    assert kept_id in after, "deleting one manager also removed the other from the listing"

    code, message = _refusal(lambda: control.get_payment_manager(paymentManagerId=dropped_id))
    # The wording is graded with the requested id in its slot, so no run-specific id is pinned.
    got = (code, message.replace(dropped_id, "<id>"))
    assert got == ("ResourceNotFoundException", "Payment manager not found: <id>"), (
        f"read of the deleted manager answered {got!r}"
    )


def _list_all(control):
    """Every manager summary by id, read one page of one at a time."""
    kwargs = {"maxResults": 1}
    seen = {}
    for _ in range(100):
        page = control.list_payment_managers(**kwargs)
        assert len(page["paymentManagers"]) <= 1, (
            f"maxResults=1 page held {len(page['paymentManagers'])} summaries"
        )
        for summary in page["paymentManagers"]:
            seen[summary["paymentManagerId"]] = summary
        token = page.get("nextToken")
        if not token:
            return seen
        kwargs["nextToken"] = token
    raise AssertionError("listing did not end within 100 pages")


def _poll_listing(control, done, timeout_s=120.0):
    deadline = time.monotonic() + timeout_s
    while True:
        seen = _list_all(control)
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"listing never reached the expected membership; {len(seen)} listed")
        time.sleep(2)


def _service_role(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-pm-list-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # The service creates, tags and later deletes the manager's workload identity as this role.
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="workload-identity-tagging",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _WORKLOAD_IDENTITY_ACTIONS, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="workload-identity-tagging"),
        "NoSuchEntity",
    ))
    return arn


_WORKLOAD_IDENTITY_ACTIONS = [
    "bedrock-agentcore:CreateWorkloadIdentity",
    "bedrock-agentcore:GetWorkloadIdentity",
    "bedrock-agentcore:DeleteWorkloadIdentity",
    "bedrock-agentcore:TagResource",
    "bedrock-agentcore:UntagResource",
]

# Until the new role's inline policy reaches the service, the create is refused with this
# AccessDeniedException; every other refusal is real and surfaces at once.
_PROPAGATION_PREFIX = "Access denied while creating workload identity"


def _create_manager(control, name, role_arn):
    """Create the manager, retrying only while the new role is not yet visible to the service."""
    for attempt in range(8):
        try:
            return control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
            )
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" and err.get(
                "Message", ""
            ).startswith(_PROPAGATION_PREFIX)
            if not propagating or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


def _wait_ready(control, manager_id, timeout_s=240.0):
    deadline = time.monotonic() + timeout_s
    while True:
        status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        if status == "READY":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager stayed {status!r}, expected READY")
        time.sleep(2)


def _delete_manager(control, manager_id, timeout_s=240.0):
    """Delete the manager and wait until a read no longer finds it, so its role outlives it."""
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager still present after delete: status {status!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
