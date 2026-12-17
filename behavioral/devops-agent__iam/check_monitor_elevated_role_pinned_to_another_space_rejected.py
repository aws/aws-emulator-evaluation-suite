"""monitor-elevated-role-pinned-to-another-space-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "monitor-elevated-role-pinned-to-another-space-rejected"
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
    """An elevated role whose trust names one agent space by aws:SourceArn validates on that space's
    monitor association and is refused when saved on another space of the same account.

    Reference: https://docs.aws.amazon.com/devopsagent/latest/userguide/working-with-devops-agent-working-with-directed-actions.html
    """
    devops = ctx.client("devops-agent")
    iam = ctx.client("iam")
    account = ctx.account
    lookup = {"Effect": "Allow", "Action": "ec2:DescribeInstanceStatus", "Resource": "*"}

    assumable = _role(ctx, iam, "sim2real-xsvc-dapinassume-", _trust(
        _AGENT_PRINCIPAL, "sts:AssumeRole", {"StringEquals": {"aws:SourceAccount": account}}),
        lookup)
    partition = assumable.split(":")[1]

    space_ids = {}
    for label in ("named", "other"):
        name = ctx.unique_name(f"sim2real-xsvc-dapin{label}-")
        sid = devops.create_agent_space(
            name=name, preferences={"elevatedActionsEnabled": True},
            tags={"sim2real": name})["agentSpace"]["agentSpaceId"]
        ctx.on_cleanup(_teardown(lambda sid=sid: devops.delete_agent_space(agentSpaceId=sid),
                                 "ResourceNotFoundException"))
        space_ids[label] = sid

    named_arn = f"arn:{partition}:aidevops:{ctx.region}:{account}:agentspace/{space_ids['named']}"
    pinned = _role(ctx, iam, "sim2real-xsvc-dapinrole-", _trust(_AGENT_PRINCIPAL, _ELEVATED_ACTIONS, {
        "StringEquals": {"aws:SourceAccount": account},
        "ArnEquals": {"aws:SourceArn": named_arn},
    }), {"Effect": "Allow", "Action": "ec2:StopInstances",
         "Resource": f"arn:{partition}:ec2:{ctx.region}:{account}:instance/*"})

    def config(elevated):
        cfg = {"accountId": account, "accountType": "monitor", "assumableRoleArn": assumable}
        if elevated:
            cfg["agentElevatedRoleArn"] = elevated
        return {"aws": cfg}

    assocs = {}
    for label in ("named", "other"):
        sid = space_ids[label]
        made = _settled(lambda: devops.associate_service(
            agentSpaceId=sid, serviceId="aws",
            configuration=config(pinned if label == "named" else None)))
        aid = made["associationId"]
        ctx.on_cleanup(_teardown(
            lambda sid=sid, aid=aid: devops.disassociate_service(agentSpaceId=sid,
                                                                 associationId=aid),
            "ResourceNotFoundException"))
        assocs[label] = (aid, made)

    named = assocs["named"][1]
    assert _elevated_of(named) == (pinned, "valid"), (
        f"the space the trust names answered {_elevated_of(named)!r}")

    other_id, other = assocs["other"]
    assert _elevated_of(other) == (None, None), (
        f"the association saved without an elevated role read {_elevated_of(other)!r}")
    # The assumable role is checked again on every save: one settled re-save before the refusal.
    _settled(lambda: devops.update_association(
        agentSpaceId=space_ids["other"], associationId=other_id, configuration=config(None)))
    got = _refusal(lambda: devops.update_association(
        agentSpaceId=space_ids["other"], associationId=other_id, configuration=config(pinned)))
    assert got == _TRUST_REFUSED, f"saving the role on a space its trust does not name gave {got!r}"

    after = devops.get_association(agentSpaceId=space_ids["other"],
                                   associationId=other_id)["association"]
    assert _elevated_of(after) == (None, None), (
        f"the refused update left elevated role/status {_elevated_of(after)!r}")
    named_read = devops.get_association(agentSpaceId=space_ids["named"],
                                        associationId=assocs["named"][0])["association"]
    assert _elevated_of(named_read) == (pinned, "valid"), (
        f"the named space's association read {_elevated_of(named_read)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
