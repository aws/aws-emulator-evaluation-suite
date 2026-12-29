"""create-knowledge-base-role-the-caller-may-not-pass-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-knowledge-base-role-the-caller-may-not-pass-rejected"
GROUP = "cross-service"
SERVICES = ["bedrock-agent", "iam"]

_EMBEDDER = "amazon.titan-embed-text-v2:0"
_DIMENSION = 256


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(wanted, left - 60.0))


def _wait_until(ctx, read, done, what: str, wanted_s: float):
    """Read until ``done(value)``; the deadline raises naming the last value."""
    deadline = time.monotonic() + _cap(ctx, wanted_s)
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} did not settle in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _retry(fn, codes: tuple, what: str):
    """Call ``fn`` until it stops raising one of ``codes`` (IAM propagation), at most 10 times."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what} was refused: {exc.response['Error']!r}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _store(ctx, partition: str) -> dict:
    vectors = ctx.client("s3vectors")
    bucket = ctx.unique_name("sim2real-xsvc-kbpass-").lower()[:63]
    vectors.create_vector_bucket(vectorBucketName=bucket)
    ctx.on_cleanup(
        _teardown(lambda: vectors.delete_vector_bucket(vectorBucketName=bucket), "NotFoundException")
    )
    vectors.create_index(vectorBucketName=bucket, indexName="pieces", dataType="float32",
                         dimension=_DIMENSION, distanceMetric="cosine")
    ctx.on_cleanup(
        _teardown(lambda: vectors.delete_index(vectorBucketName=bucket, indexName="pieces"),
                  "NotFoundException")
    )
    arn = f"arn:{partition}:s3vectors:{ctx.region}:{ctx.account}:bucket/{bucket}"
    return {"bucket_arn": arn, "index_arn": f"{arn}/index/pieces"}


def _role(ctx, iam, name: str, trust: dict, grants: dict) -> str:
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="grants", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="grants"),
                  "NoSuchEntity")
    )
    return arn


def _kb_ids_named(agent, name: str) -> list:
    ids, token = [], None
    while True:
        page = agent.list_knowledge_bases(**({"nextToken": token} if token else {}))
        ids += [kb["knowledgeBaseId"] for kb in page["knowledgeBaseSummaries"] if kb["name"] == name]
        token = page.get("nextToken")
        if not token:
            return ids


def _delete_kb(ctx, agent, kb_id: str) -> None:
    try:
        agent.delete_knowledge_base(knowledgeBaseId=kb_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def gone() -> bool:
        try:
            agent.get_knowledge_base(knowledgeBaseId=kb_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_until(ctx, gone, bool, f"deletion of knowledge base {kb_id}", 300.0)


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateKnowledgeBase passes its roleArn, so iam:PassRole applies: a caller allowed to pass
    one service role creates a base with it and is refused with AccessDeniedException for a twin
    role it may not pass, and no base is created for the refused call.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-permissions.html
    """
    iam, sts, agent = ctx.client("iam"), ctx.client("sts"), ctx.client("bedrock-agent")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    model_arn = f"arn:{partition}:bedrock:{ctx.region}::foundation-model/{_EMBEDDER}"
    store = _store(ctx, partition)

    service_trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}],
    }
    store_grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": model_arn},
            {"Effect": "Allow",
             "Action": ["s3vectors:GetIndex", "s3vectors:PutVectors", "s3vectors:GetVectors",
                        "s3vectors:QueryVectors", "s3vectors:DeleteVectors"],
             "Resource": [store["bucket_arn"], store["index_arn"]]},
        ],
    }
    passable_name = ctx.unique_name("sim2real-xsvc-kbpass-ok-")[:64]
    withheld_name = ctx.unique_name("sim2real-xsvc-kbpass-no-")[:64]
    passable = _role(ctx, iam, passable_name, service_trust, store_grants)
    withheld = _role(ctx, iam, withheld_name, service_trust, store_grants)
    for arn, name in ((passable, passable_name), (withheld, withheld_name)):
        assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/{re.escape(name)}", arn), (
            f"role ARN {arn!r} is not this account's role {name!r}"
        )

    caller_name = ctx.unique_name("sim2real-xsvc-kbpass-caller-")[:64]
    caller_trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    caller_grants = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["bedrock:CreateKnowledgeBase", "bedrock:GetKnowledgeBase",
                        "bedrock:ListKnowledgeBases", "bedrock:TagResource"],
             "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": passable,
             "Condition": {"StringEquals": {"iam:PassedToService": "bedrock.amazonaws.com"}}},
        ],
    }
    caller_role = _role(ctx, iam, caller_name, caller_trust, caller_grants)
    creds = _retry(
        lambda: sts.assume_role(RoleArn=caller_role, RoleSessionName="kb-creator")["Credentials"],
        ("AccessDenied",), "AssumeRole of the restricted caller role")
    restricted = ctx.client("bedrock-agent", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{caller_name}/kb-creator"

    def create(name: str, role_arn: str):
        return restricted.create_knowledge_base(
            name=name,
            roleArn=role_arn,
            knowledgeBaseConfiguration={
                "type": "VECTOR",
                "vectorKnowledgeBaseConfiguration": {
                    "embeddingModelArn": model_arn,
                    "embeddingModelConfiguration": {
                        "bedrockEmbeddingModelConfiguration": {"dimensions": _DIMENSION}},
                },
            },
            storageConfiguration={
                "type": "S3_VECTORS",
                "s3VectorsConfiguration": {"vectorBucketArn": store["bucket_arn"],
                                           "indexArn": store["index_arn"]},
            },
            tags={"sim2real": CHECK},
        )["knowledgeBase"]

    # Positive control first: the restricted caller's grants are in force and it may pass one role.
    allowed_name = ctx.unique_name("sim2real-xsvc-kbpass-allowed-")[:100]
    allowed = _retry(lambda: create(allowed_name, passable),
                     ("AccessDeniedException", "ValidationException"),
                     "CreateKnowledgeBase with the role the caller may pass")
    ctx.on_cleanup(lambda k=allowed["knowledgeBaseId"]: _delete_kb(ctx, agent, k))
    assert allowed["roleArn"] == passable, "the allowed base must be bound to the passable role"

    refused_name = ctx.unique_name("sim2real-xsvc-kbpass-refused-")[:100]

    def attempt():
        kb = create(refused_name, withheld)
        ctx.on_cleanup(lambda k=kb["knowledgeBaseId"]: _delete_kb(ctx, agent, k))
        return kb

    got = _refusal(attempt)
    expected = (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: iam:PassRole on resource: "
        f"{withheld} because no identity-based policy allows the iam:PassRole action",
    )
    assert got == expected, f"CreateKnowledgeBase with the withheld role: expected {expected!r}, got {got!r}"

    # The refusal created nothing, while the allowed base is listed under the same caller rights.
    listed = _wait_until(ctx, lambda: _kb_ids_named(agent, allowed_name),
                         lambda v: allowed["knowledgeBaseId"] in v,
                         "the allowed base in ListKnowledgeBases", 120.0)
    assert listed == [allowed["knowledgeBaseId"]], f"allowed name lists {listed!r}"
    assert _kb_ids_named(agent, refused_name) == [], "the refused create left a knowledge base"
    stored = agent.get_knowledge_base(knowledgeBaseId=allowed["knowledgeBaseId"])["knowledgeBase"]
    assert stored["roleArn"] == passable, "the allowed base is not bound to the passable role"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
