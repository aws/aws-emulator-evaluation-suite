"""bedrock-association-user-arn-as-access-role-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bedrock-association-user-arn-as-access-role-rejected"
GROUP = "assistant-associations"
SERVICES = ["qconnect"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _associations(qc, assistant_id):
    out = []
    for page in qc.get_paginator("list_assistant_associations").paginate(assistantId=assistant_id):
        out.extend(page["assistantAssociationSummaries"])
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An external Bedrock knowledge base association refuses an accessRoleArn naming an existing
    IAM user with BadRequestException, accepts an existing role ARN and lists only that one.
    """
    qc = ctx.client("qconnect")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-behav-qkbrole-")
    kb_arn = (f"arn:aws:bedrock:{ctx.region}:{ctx.account}:knowledge-base/"
              f"{uuid.uuid4().hex[:10].upper()}")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "wisdom.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name, PolicyName="retrieve-from-knowledge-base",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "bedrock:Retrieve", "Resource": kb_arn}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="retrieve-from-knowledge-base"),
        "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", f"role ARN {role_arn!r}"

    assistant_id = qc.create_assistant(
        name=ctx.unique_name("sim2real-behav-qkbasst-"), type="AGENT", tags={"sim2real": CHECK},
    )["assistant"]["assistantId"]
    ctx.on_cleanup(_teardown(lambda: qc.delete_assistant(assistantId=assistant_id),
                             "ResourceNotFoundException"))

    def associate(access_role_arn):
        return qc.create_assistant_association(
            assistantId=assistant_id, associationType="EXTERNAL_BEDROCK_KNOWLEDGE_BASE",
            association={"externalBedrockKnowledgeBaseConfig": {
                "bedrockKnowledgeBaseArn": kb_arn, "accessRoleArn": access_role_arn}},
        )["assistantAssociation"]

    def drop(assoc_id):
        ctx.on_cleanup(_teardown(
            lambda: qc.delete_assistant_association(
                assistantId=assistant_id, assistantAssociationId=assoc_id),
            "ResourceNotFoundException"))

    user_name = ctx.unique_name("sim2real-behav-qkbuser-")
    user_arn = iam.create_user(
        UserName=user_name, Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_user(UserName=user_name), "NoSuchEntity"))
    assert user_arn == f"arn:aws:iam::{ctx.account}:user/{user_name}", f"user ARN {user_arn!r}"
    try:
        made = associate(user_arn)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"),
               exc.response["ResponseMetadata"]["HTTPStatusCode"])
    else:
        drop(made["assistantAssociationId"])
        raise AssertionError(f"an IAM user ARN was accepted as the access role: {made!r}")
    assert got == ("BadRequestException", "Invalid request body", 400), (
        f"an IAM user ARN as accessRoleArn answered {got!r}"
    )

    made = associate(role_arn)
    drop(made["assistantAssociationId"])
    read = qc.get_assistant_association(
        assistantId=assistant_id, assistantAssociationId=made["assistantAssociationId"],
    )["assistantAssociation"]
    assert read["associationType"] == "EXTERNAL_BEDROCK_KNOWLEDGE_BASE", (
        f"association type {read['associationType']!r}"
    )
    assert read["associationData"]["externalBedrockKnowledgeBaseConfig"] == {
        "bedrockKnowledgeBaseArn": kb_arn, "accessRoleArn": role_arn,
    }, f"the association stores {read['associationData']!r}"
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    listed = [a["assistantAssociationId"] for a in _associations(qc, assistant_id)]
    while not listed and time.monotonic() < deadline:
        time.sleep(2)
        listed = [a["assistantAssociationId"] for a in _associations(qc, assistant_id)]
    assert listed == [made["assistantAssociationId"]], f"the assistant lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
