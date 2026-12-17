"""monitor-elevated-role-untrusted-principal-rejected-at-save."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitor-elevated-role-untrusted-principal-rejected-at-save"
GROUP = "directed-actions"
SERVICES = ["devops-agent", "iam"]

_AGENT_PRINCIPAL = "aidevops.amazonaws.com"
_ELEVATED_ACTIONS = ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"]
_TRUST_REFUSED = (
    "ValidationException",
    "Invalid STS role configuration for session monitorElevatedRoleVerificationSession. "
    "Verify the role's trust policy.",
)


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _trust(principal, actions, condition=None):
    statement = {"Effect": "Allow", "Principal": {"Service": principal}, "Action": actions}
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def _role(ctx, iam, prefix, trust, permissions):
    """A tagged role with one inline policy; both deletes registered. Returns the role's ARN."""
    name = ctx.unique_name(prefix)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="scoped", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [permissions]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="scoped"),
                             "NoSuchEntity"))
    return arn


def _settled(call):
    """``call()``, retried while the roles it names are still propagating through IAM."""
    for attempt in range(9):
        try:
            return call()["association"]
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err.get("Code") == "ValidationException" and err.get("Message", "").startswith(
                "Invalid STS role configuration for session ")
            if not settling or attempt == 8:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


def _elevated_of(association):
    aws = association["configuration"]["aws"]
    return aws.get("agentElevatedRoleArn"), aws.get("agentElevatedRoleArnStatus")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """On a monitor-account association an elevated role is validated when saved: a role trusting
    the agent reads valid at once, and one trusting another principal is refused, leaving it as is.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/userguide/working-with-devops-agent-working-with-directed-actions.html
    """
    devops = ctx.client("devops-agent")
    iam = ctx.client("iam")
    account = ctx.account
    read_only = {"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}

    assumable = _role(ctx, iam, "sim2real-xsvc-daassume-", _trust(
        _AGENT_PRINCIPAL, "sts:AssumeRole", {"StringEquals": {"aws:SourceAccount": account}}),
        read_only)
    partition = assumable.split(":")[1]
    act_on_tagged = {
        "Effect": "Allow",
        "Action": ["ec2:StartInstances", "ec2:StopInstances", "ec2:RebootInstances"],
        "Resource": f"arn:{partition}:ec2:{ctx.region}:{account}:instance/*",
        "Condition": {"StringEquals": {"aws:ResourceTag/DevOpsAgentManaged": "true"}},
    }
    trusted = _role(ctx, iam, "sim2real-xsvc-daelevok-", _trust(
        _AGENT_PRINCIPAL, _ELEVATED_ACTIONS, {
            "StringEquals": {"aws:SourceAccount": account},
            "ArnLike": {"aws:SourceArn": f"arn:{partition}:aidevops:{ctx.region}:{account}:agentspace/*"},
        }), act_on_tagged)
    untrusted = _role(ctx, iam, "sim2real-xsvc-daelevec2-",
                      _trust("ec2.amazonaws.com", "sts:AssumeRole"), act_on_tagged)

    space_name = ctx.unique_name("sim2real-xsvc-daspace-")
    space = devops.create_agent_space(name=space_name, preferences={"elevatedActionsEnabled": True},
                                      tags={"sim2real": space_name})["agentSpace"]
    space_id = space["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: devops.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    def config(elevated):
        return {"aws": {"accountId": account, "accountType": "monitor",
                        "assumableRoleArn": assumable, "agentElevatedRoleArn": elevated}}

    created = _settled(lambda: devops.associate_service(
        agentSpaceId=space_id, serviceId="aws", configuration=config(trusted)))
    assoc_id = created["associationId"]
    ctx.on_cleanup(_teardown(
        lambda: devops.disassociate_service(agentSpaceId=space_id, associationId=assoc_id),
        "ResourceNotFoundException"))
    assert _elevated_of(created) == (trusted, "valid"), (
        f"AssociateService answered elevated role/status {_elevated_of(created)!r}")
    # The assumable role is checked again on every save: one settled re-save before the refusal.
    _settled(lambda: devops.update_association(
        agentSpaceId=space_id, associationId=assoc_id, configuration=config(trusted)))
    read = devops.get_association(agentSpaceId=space_id, associationId=assoc_id)["association"]
    assert _elevated_of(read) == (trusted, "valid"), (
        f"GetAssociation after the save read {_elevated_of(read)!r}")

    got = _refusal(lambda: devops.update_association(
        agentSpaceId=space_id, associationId=assoc_id, configuration=config(untrusted)))
    assert got == _TRUST_REFUSED, f"saving a role trusting ec2 gave {got!r}"

    after = devops.get_association(agentSpaceId=space_id, associationId=assoc_id)["association"]
    assert _elevated_of(after) == (trusted, "valid"), (
        f"the refused update left elevated role/status {_elevated_of(after)!r}")
    assert after["updatedAt"] == read["updatedAt"], (
        f"the refused update moved updatedAt from {read['updatedAt']!r} to {after['updatedAt']!r}")
    listed = [(a["associationId"], _elevated_of(a))
              for page in devops.get_paginator("list_associations").paginate(agentSpaceId=space_id)
              for a in page["associations"]]
    assert listed == [(assoc_id, (trusted, "valid"))], f"ListAssociations held {listed!r}"

    again = devops.update_association(agentSpaceId=space_id, associationId=assoc_id,
                                      configuration=config(trusted))["association"]
    assert _elevated_of(again) == (trusted, "valid"), (
        f"re-saving the trusted role answered {_elevated_of(again)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
