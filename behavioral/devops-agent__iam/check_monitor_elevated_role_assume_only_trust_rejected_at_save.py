"""monitor-elevated-role-assume-only-trust-rejected-at-save."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitor-elevated-role-assume-only-trust-rejected-at-save"
GROUP = "directed-actions"
SERVICES = ["devops-agent", "iam"]

_AGENT_PRINCIPAL = "aidevops.amazonaws.com"
_WITH_SOURCE_IDENTITY = ["sts:AssumeRole", "sts:SetSourceIdentity"]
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


def _refusal_once_assumable(fn):
    """The refusal of ``fn()`` once the role it names can be assumed at all.

    Until the new role propagates, the agent's assume-role fails before it can test the trust's
    other actions, which answers the generic STS message instead.
    """
    for attempt in range(9):
        got = _refusal(fn)
        generic = got[0] == "ValidationException" and (got[1] or "").startswith(
            "Invalid STS role configuration for session ")
        if not generic or attempt == 8:
            return got
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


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
    """A monitor-account elevated role whose trust grants the agent only sts:AssumeRole is refused
    when saved, while the same trust adding sts:SetSourceIdentity, without sts:TagSession, is valid.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/userguide/working-with-devops-agent-working-with-directed-actions.html
    """
    devops = ctx.client("devops-agent")
    iam = ctx.client("iam")
    account = ctx.account
    describe = {"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}

    assumable = _role(ctx, iam, "sim2real-xsvc-dasiassume-", _trust(
        _AGENT_PRINCIPAL, "sts:AssumeRole", {"StringEquals": {"aws:SourceAccount": account}}),
        describe)
    partition = assumable.split(":")[1]
    deputy_guard = {
        "StringEquals": {"aws:SourceAccount": account},
        "ArnLike": {"aws:SourceArn": f"arn:{partition}:aidevops:{ctx.region}:{account}:agentspace/*"},
    }
    reboot = {"Effect": "Allow", "Action": "ec2:RebootInstances",
              "Resource": f"arn:{partition}:ec2:{ctx.region}:{account}:instance/*"}
    with_identity = _role(ctx, iam, "sim2real-xsvc-dasiok-",
                          _trust(_AGENT_PRINCIPAL, _WITH_SOURCE_IDENTITY, deputy_guard), reboot)
    assume_only = _role(ctx, iam, "sim2real-xsvc-dasibare-",
                        _trust(_AGENT_PRINCIPAL, ["sts:AssumeRole"], deputy_guard), reboot)

    space_name = ctx.unique_name("sim2real-xsvc-dasispace-")
    space_id = devops.create_agent_space(
        name=space_name, preferences={"elevatedActionsEnabled": True},
        tags={"sim2real": space_name})["agentSpace"]["agentSpaceId"]
    ctx.on_cleanup(_teardown(lambda: devops.delete_agent_space(agentSpaceId=space_id),
                             "ResourceNotFoundException"))

    def config(elevated):
        return {"aws": {"accountId": account, "accountType": "monitor",
                        "assumableRoleArn": assumable, "agentElevatedRoleArn": elevated}}

    created = _settled(lambda: devops.associate_service(
        agentSpaceId=space_id, serviceId="aws", configuration=config(with_identity)))
    assoc_id = created["associationId"]
    ctx.on_cleanup(_teardown(
        lambda: devops.disassociate_service(agentSpaceId=space_id, associationId=assoc_id),
        "ResourceNotFoundException"))
    assert _elevated_of(created) == (with_identity, "valid"), (
        f"a trust with sts:SetSourceIdentity answered {_elevated_of(created)!r}")

    # The assumable role is checked again on every save: one settled re-save before the refusal.
    _settled(lambda: devops.update_association(
        agentSpaceId=space_id, associationId=assoc_id, configuration=config(with_identity)))

    want = (
        "ValidationException",
        f"Elevated role trust policy validation failed for {assume_only}: the role allows "
        "sts:AssumeRole but rejects the SourceIdentity-stamped assumption the agent-actions "
        "credential flow performs \u2014 the trust policy is missing sts:SetSourceIdentity. Grant "
        f"the {_AGENT_PRINCIPAL} service principal sts:AssumeRole, sts:SetSourceIdentity, "
        "sts:TagSession (sts:TagSession is optional but recommended for CloudTrail attribution).",
    )
    got = _refusal_once_assumable(lambda: devops.update_association(
        agentSpaceId=space_id, associationId=assoc_id, configuration=config(assume_only)))
    assert got == want, f"saving an sts:AssumeRole-only trust gave {got!r}"

    after = devops.get_association(agentSpaceId=space_id, associationId=assoc_id)["association"]
    assert _elevated_of(after) == (with_identity, "valid"), (
        f"the refused update left elevated role/status {_elevated_of(after)!r}")
    listed = [(a["associationId"], _elevated_of(a))
              for page in devops.get_paginator("list_associations").paginate(agentSpaceId=space_id)
              for a in page["associations"]]
    assert listed == [(assoc_id, (with_identity, "valid"))], f"ListAssociations held {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
