"""create-flow-with-key-policy-denying-bedrock-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-flow-with-key-policy-denying-bedrock-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agent", "kms"]

_KMS_REFUSAL = (
    "You don't have access to the KMS key or the key can't be used. Check the status of the key "
    "and that the kms:GenerateDataKey permission is correctly configured in your key and role "
    "policies. Then retry your request."
)
_PASSTHROUGH = {
    "nodes": [
        {"name": "Start", "type": "Input", "outputs": [{"name": "document", "type": "String"}]},
        {
            "name": "Finish",
            "type": "Output",
            "inputs": [{"name": "document", "type": "String", "expression": "$.data"}],
        },
    ],
    "connections": [
        {
            "name": "StartToFinish",
            "source": "Start",
            "target": "Finish",
            "type": "Data",
            "configuration": {"data": {"sourceOutput": "document", "targetInput": "document"}},
        }
    ],
}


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _key_policy(account: str, region: str, deny_bedrock: bool) -> str:
    statements = [
        {
            "Sid": "AccountAdministers",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "kms:*",
            "Resource": "*",
        }
    ]
    if deny_bedrock:
        statements.append(
            {
                "Sid": "RefuseUseThroughBedrock",
                "Effect": "Deny",
                "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {"StringEquals": {"kms:ViaService": f"bedrock.{region}.amazonaws.com"}},
            }
        )
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _make_key(ctx, kms, deny_bedrock: bool) -> str:
    arn = kms.create_key(
        Description="sim2real flow encryption key",
        Policy=_key_policy(ctx.account, ctx.region, deny_bedrock),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda k=arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    assert re.fullmatch(rf"arn:aws:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", arn), (
        "CreateKey returned an ARN that is not a key ARN of this account and Region"
    )
    return arn


def _execution_role(ctx, iam) -> str:
    """A role Bedrock Flows may assume; the passthrough flow needs no permissions of its own."""
    name = ctx.unique_name("sim2real-flowkms-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        "CreateRole returned an ARN that is not this account's role of that name"
    )
    return arn


def _flow_names(agent) -> set[str]:
    names: set[str] = set()
    token = None
    while True:
        page = agent.list_flows(**({"nextToken": token} if token else {}))
        names.update(f["name"] for f in page["flowSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


def _delete_flow(agent, flow_id: str) -> None:
    """Delete the flow and wait until it reads absent, so its key outlives it."""
    try:
        agent.delete_flow(flowIdentifier=flow_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(30):
        try:
            agent.get_flow(flowIdentifier=flow_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the deleted flow still reads back after 60 s")


def _delete_named(agent, name: str) -> None:
    """Delete every flow called ``name``, so a wrongly accepted create cannot leak."""
    ids: list[str] = []
    token = None
    while True:
        page = agent.list_flows(**({"nextToken": token} if token else {}))
        ids.extend(f["id"] for f in page["flowSummaries"] if f["name"] == name)
        token = page.get("nextToken")
        if not token:
            break
    for flow_id in ids:
        _delete_flow(agent, flow_id)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFlow naming a key whose policy denies its use through Bedrock is refused with
    AccessDeniedException and creates nothing, while the same flow under an allowing key is created.
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    agent = ctx.client("bedrock-agent")
    denying_key = _make_key(ctx, kms, deny_bedrock=True)
    allowing_key = _make_key(ctx, kms, deny_bedrock=False)
    role_arn = _execution_role(ctx, iam)

    allowed_name = ctx.unique_name("sim2real-flowok-")
    created = agent.create_flow(
        name=allowed_name,
        executionRoleArn=role_arn,
        definition=_PASSTHROUGH,
        customerEncryptionKeyArn=allowing_key,
        tags={"sim2real": CHECK},
    )
    flow_id = created["id"]
    ctx.on_cleanup(lambda f=flow_id: _delete_flow(agent, f))
    assert re.fullmatch(r"[0-9a-zA-Z]{10}", flow_id), (
        f"the flow id is not 10 letters or digits ({len(flow_id)} chars)"
    )
    stored = agent.get_flow(flowIdentifier=flow_id)
    assert stored.get("customerEncryptionKeyArn") == allowing_key, (
        f"GetFlow names key {stored.get('customerEncryptionKeyArn')!r}"
    )

    denied_name = ctx.unique_name("sim2real-flowno-")
    ctx.on_cleanup(lambda n=denied_name: _delete_named(agent, n))
    code, message = _refusal(
        lambda: agent.create_flow(
            name=denied_name,
            executionRoleArn=role_arn,
            definition=_PASSTHROUGH,
            customerEncryptionKeyArn=denying_key,
            tags={"sim2real": CHECK},
        )
    )
    assert code == "AccessDeniedException", f"refusal code was {code!r}"
    assert message == _KMS_REFUSAL, f"refusal message was {message!r}"

    names = _flow_names(agent)
    for _ in range(15):  # a new flow may reach ListFlows a moment after CreateFlow returns
        if allowed_name in names:
            break
        time.sleep(2)
        names = _flow_names(agent)
    assert allowed_name in names, "the flow created under the allowing key never reached ListFlows"
    assert denied_name not in names, "the refused CreateFlow still left a flow behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
