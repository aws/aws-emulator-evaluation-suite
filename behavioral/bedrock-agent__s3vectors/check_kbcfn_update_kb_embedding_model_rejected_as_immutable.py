"""kbcfn-update-kb-embedding-model-rejected-as-immutable."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kbcfn-update-kb-embedding-model-rejected-as-immutable"
GROUP = "kb-vector-config-immutability"
SERVICES = ["bedrock-agent", "s3vectors"]

TITAN_V2 = "amazon.titan-embed-text-v2:0"
COHERE_EN_V3 = "cohere.embed-english-v3"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateKnowledgeBase with a different embeddingModelArn, and separately with an added
    dimensions setting, are each refused ValidationException "You cannot modify the Vector
    knowledge base configuration once it is created.", leaving the vector config untouched."""
    tok = ctx.unique_name("sim2real-kbcfn-")
    role, bucket = _base(ctx, tok)
    kb, code, msg = _create_kb(ctx, f"{tok}-kb", role, bucket, "idx-a", TITAN_V2)
    assert kb is not None and kb["status"] == "ACTIVE", f"control KB create: {code!r} {msg!r} {kb!r}"
    want_msg = "You cannot modify the Vector knowledge base configuration once it is created."

    for label, vec in (
            ("model", {"embeddingModelArn": _model_arn(ctx, COHERE_EN_V3)}),
            ("dimensions", {"embeddingModelArn": _model_arn(ctx, TITAN_V2),
                            "embeddingModelConfiguration": {
                                "bedrockEmbeddingModelConfiguration": {"dimensions": 512}}})):
        code, msg = _update_kb(ctx, kb, knowledgeBaseConfiguration={
            "type": "VECTOR", "vectorKnowledgeBaseConfiguration": vec})
        assert (code, msg) == ("ValidationException", want_msg), (
            f"changing the {label} answered {code!r}: {msg!r}"
        )
    now = _settled(ctx, kb["knowledgeBaseId"])
    assert now["knowledgeBaseConfiguration"]["vectorKnowledgeBaseConfiguration"] == {
        "embeddingModelArn": _model_arn(ctx, TITAN_V2)}, (
        f"a refused update still changed the vector config: {now['knowledgeBaseConfiguration']!r}"
    )

    code, msg = _update_kb(ctx, kb, description="control: same vector configuration")
    assert code == _SUCCEEDED, f"the unchanged-configuration update was refused {code!r}: {msg!r}"
    now = _settled(ctx, kb["knowledgeBaseId"])
    assert (now["status"], now.get("description")) == (
        "ACTIVE", "control: same vector configuration"), (
        f"after the control update: {now['status']!r}, {now.get('description')!r}"
    )


_KB_DEADLINE_S = 240


def _poll(probe, predicate, *, timeout_s=240.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


_SUCCEEDED = "<succeeded>"


def _err(fn) -> tuple[str, str]:
    """(code, message) fn() raises, or (_SUCCEEDED, "") when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return _SUCCEEDED, ""


def _model_arn(ctx, model_id: str) -> str:
    return f"arn:aws:bedrock:{ctx.region}::foundation-model/{model_id}"


def _kb(ctx, kb_id: str) -> dict:
    """get_knowledge_base, retrying ONLY AccessDeniedException for a bounded window (measured: the
    pool caller was refused once seconds after a KB appeared, then allowed)."""
    deadline = time.monotonic() + 60.0
    while True:
        try:
            return ctx.client("bedrock-agent").get_knowledge_base(
                knowledgeBaseId=kb_id)["knowledgeBase"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(3)


def _vector_store(ctx, tok: str, indexes: dict[str, int]) -> str:
    """An S3 vector bucket with float32/cosine indexes {name: dimension}; returns the bucket ARN.
    Cleanups are registered before each create and delete in reverse."""
    s3v = ctx.client("s3vectors")
    bucket = f"{tok}-vec"

    def _drop_bucket() -> None:
        try:
            s3v.delete_vector_bucket(vectorBucketName=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_drop_bucket)
    s3v.create_vector_bucket(vectorBucketName=bucket)
    for name, dim in indexes.items():
        def _drop_index(n=name) -> None:
            try:
                s3v.delete_index(vectorBucketName=bucket, indexName=n)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NotFoundException":
                    raise

        ctx.on_cleanup(_drop_index)
        s3v.create_index(vectorBucketName=bucket, indexName=name, dataType="float32",
                         dimension=dim, distanceMetric="cosine")
    return s3v.get_vector_bucket(vectorBucketName=bucket)["vectorBucket"]["vectorBucketArn"]


def _kb_role(ctx, tok: str) -> str:
    """A role Bedrock may assume for this account's knowledge bases, with model + s3vectors access."""
    iam = ctx.client("iam")
    name = f"{tok}-kb-role"

    def _drop() -> None:
        try:
            iam.delete_role_policy(RoleName=name, PolicyName="kb-access")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock.amazonaws.com"},
                       "Action": "sts:AssumeRole",
                       "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}])["Role"]["Arn"]
    iam.put_role_policy(RoleName=name, PolicyName="kb-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "bedrock:InvokeModel",
             "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/*"},
            {"Effect": "Allow", "Action": ["s3vectors:GetIndex", "s3vectors:PutVectors",
                                           "s3vectors:GetVectors", "s3vectors:DeleteVectors",
                                           "s3vectors:QueryVectors", "s3vectors:ListVectors"],
             "Resource": "*"}]}))
    return arn


def _create_kb(ctx, name: str, role_arn: str, bucket_arn: str, index: str, model_id: str, *,
               dimensions: int | None = None, description: str | None = None):
    """create_knowledge_base; returns (kb dict | None, error code, error message).

    A fresh role can be refused for a few seconds ("cannot assume" / not authorized); only that
    refusal is retried, for a bounded window, so a genuine rejection is returned on first sight.
    The delete is registered right after a create succeeds.
    """
    ba = ctx.client("bedrock-agent")
    vec: dict = {"embeddingModelArn": _model_arn(ctx, model_id)}
    if dimensions is not None:
        vec["embeddingModelConfiguration"] = {
            "bedrockEmbeddingModelConfiguration": {"dimensions": dimensions}}
    kw = {"description": description} if description is not None else {}
    deadline = time.monotonic() + 90.0
    while True:
        try:
            kb = ba.create_knowledge_base(
                name=name, roleArn=role_arn,
                knowledgeBaseConfiguration={"type": "VECTOR",
                                            "vectorKnowledgeBaseConfiguration": vec},
                storageConfiguration={"type": "S3_VECTORS", "s3VectorsConfiguration": {
                    "vectorBucketArn": bucket_arn, "indexName": index}},
                tags={"sim2real-check": CHECK}, **kw)["knowledgeBase"]
            break
        except ClientError as exc:
            code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
            role_lag = "assume" in msg.lower() or "role" in msg.lower() and "not authorized" in msg
            if role_lag and time.monotonic() < deadline:
                time.sleep(5)
                continue
            return None, code, msg

    def _drop(kb_id=kb["knowledgeBaseId"]) -> None:
        try:
            ba.delete_knowledge_base(knowledgeBaseId=kb_id)
            _poll(lambda: _err(lambda: ba.get_knowledge_base(knowledgeBaseId=kb_id))[0],
                  lambda c: c == "ResourceNotFoundException", timeout_s=120.0, interval_s=4.0,
                  description=f"KB {kb_id} deleted")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(_drop)
    got = _poll(lambda: _kb(ctx, kb["knowledgeBaseId"]), lambda k: k["status"] != "CREATING",
                timeout_s=float(_KB_DEADLINE_S), interval_s=3.0,
                description=f"KB {name} left CREATING")
    return got, "", ""


def _update_kb(ctx, kb: dict, **overrides):
    """update_knowledge_base from a get_knowledge_base snapshot plus overrides; (code, message)."""
    args = {"knowledgeBaseId": kb["knowledgeBaseId"], "name": kb["name"], "roleArn": kb["roleArn"],
            "knowledgeBaseConfiguration": kb["knowledgeBaseConfiguration"],
            "storageConfiguration": kb["storageConfiguration"]}
    if "description" in kb:
        args["description"] = kb["description"]
    args.update(overrides)
    args = {k: v for k, v in args.items() if v is not None}
    return _err(lambda: ctx.client("bedrock-agent").update_knowledge_base(**args))


def _settled(ctx, kb_id: str) -> dict:
    return _poll(lambda: _kb(ctx, kb_id), lambda k: k["status"] not in ("UPDATING", "CREATING"),
                 timeout_s=float(_KB_DEADLINE_S), interval_s=3.0,
                 description=f"KB {kb_id} settled")


def _base(ctx, tok: str, *, dims: dict[str, int] | None = None) -> tuple[str, str]:
    """(role arn, vector bucket arn) for a check's own KB."""
    role = _kb_role(ctx, tok)
    bucket = _vector_store(ctx, tok, dims or {"idx-a": 1024, "idx-b": 1024})
    return role, bucket


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
