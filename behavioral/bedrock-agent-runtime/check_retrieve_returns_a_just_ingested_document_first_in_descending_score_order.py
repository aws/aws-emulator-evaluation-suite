"""retrieve-returns-a-just-ingested-document-first-in-descending-score-order."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "retrieve-returns-a-just-ingested-document-first-in-descending-score-order"
GROUP = "data-plane"
SERVICES = ["bedrock-agent-runtime"]

_EMBED_MODEL = "amazon.titan-embed-text-v2:0"
_DIMENSION = 1024
_ROLE_WAIT_S = 90.0
_KB_READY_S = 240.0
_SOURCE_READY_S = 120.0
_INDEXED_S = 300.0
_VISIBLE_S = 120.0
_GONE_S = 180.0

_TOPICS = {
    "orchard": "The orchard keeper prunes {t} apple trees each winter and records the harvest in a ledger.",
    "harbor": "The harbor pilot guides {t} cargo vessels through the narrow channel at high tide.",
    "observatory": "The observatory clerk catalogues {t} comet sightings on brass index cards.",
}
_LATE_TOPIC = "The bakery apprentice folds {t} croissant layers by hand before dawn."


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


def _wait(ctx, read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    left = ctx.time_left()
    budget = budget_s if left is None else max(1.0, min(budget_s, left - 5.0))
    deadline = time.monotonic() + budget
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _until_gone(ctx, read, not_found: str, what: str) -> None:
    """Poll ``read()`` until it raises ``not_found``."""

    def probe():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return None
            raise

    _wait(ctx, probe, lambda v: v is None, _GONE_S, what)


def _make_role(ctx, vector_bucket_arn: str) -> str:
    """A role Bedrock assumes to embed with the model and write to the check's vector bucket."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kbrar-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK[:250]}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBED_MODEL}",
            },
            {
                "Effect": "Allow",
                "Action": "s3vectors:*",
                "Resource": [vector_bucket_arn, f"{vector_bucket_arn}/*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="kb-access", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="kb-access"), "NoSuchEntity"
    ))
    return arn


def _create_kb(ctx, agent, kwargs: dict) -> str:
    """CreateKnowledgeBase, retried while the new role is still propagating to Bedrock."""
    for attempt in range(10):
        try:
            return agent.create_knowledge_base(**kwargs)["knowledgeBase"]["knowledgeBaseId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, _ROLE_WAIT_S / 6))
    raise AssertionError("unreachable")


def _ingest(agent, kb_id: str, ds_id: str, docs: dict) -> None:
    agent.ingest_knowledge_base_documents(
        knowledgeBaseId=kb_id,
        dataSourceId=ds_id,
        documents=[
            {"content": {"dataSourceType": "CUSTOM", "custom": {
                "customDocumentIdentifier": {"id": doc_id},
                "sourceType": "IN_LINE",
                "inlineContent": {"type": "TEXT", "textContent": {"data": text}},
            }}}
            for doc_id, text in docs.items()
        ],
    )


def _await_indexed(ctx, agent, kb_id: str, ds_id: str, ids: list) -> None:
    """Poll GetKnowledgeBaseDocuments until every id is INDEXED; a FAILED document raises."""

    def read():
        details = agent.get_knowledge_base_documents(
            knowledgeBaseId=kb_id,
            dataSourceId=ds_id,
            documentIdentifiers=[{"dataSourceType": "CUSTOM", "custom": {"id": i}} for i in ids],
        )["documentDetails"]
        states = {d["identifier"]["custom"]["id"]: d["status"] for d in details}
        failed = {i: s for i, s in states.items() if s == "FAILED"}
        assert not failed, f"documents failed to index: {failed!r}"
        return states

    _wait(ctx, read, lambda s: all(s.get(i) == "INDEXED" for i in ids), _INDEXED_S,
          f"all of {len(ids)} documents INDEXED")


def _retrieve(runtime, kb_id: str, text: str) -> list:
    return runtime.retrieve(
        knowledgeBaseId=kb_id,
        retrievalQuery={"text": text},
        retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": 5}},
    )["retrievalResults"]


def _ranked_ids(results: list, allowed: set) -> list:
    """The custom document ids in result order, checking each names one the check wrote."""
    ids = []
    for n, r in enumerate(results):
        loc = r["location"]
        assert loc["type"] == "CUSTOM", f"result {n} location type {loc['type']!r}, expected 'CUSTOM'"
        doc = loc["customDocumentLocation"]["id"]
        assert doc in allowed, f"result {n} names document {doc!r}, not one the check wrote"
        ids.append(doc)
    scores = [r["score"] for r in results]
    assert scores == sorted(scores, reverse=True), f"results not in descending score order: {scores!r}"
    return ids


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A document ingested into a knowledge base is returned by Retrieve once it is INDEXED, ranked
    first for its own text, with every result in descending relevance score order.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-test-retrieve.html
    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/kb-direct-ingestion.html
    """
    agent = ctx.client("bedrock-agent")
    runtime = ctx.client("bedrock-agent-runtime")
    s3v = ctx.client("s3vectors")

    vbucket = ctx.unique_name("sim2real-kbrar-vb-").lower()[:63]
    s3v.create_vector_bucket(vectorBucketName=vbucket)
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_vector_bucket(vectorBucketName=vbucket), "NotFoundException"
    ))
    vbucket_arn = s3v.get_vector_bucket(vectorBucketName=vbucket)["vectorBucket"]["vectorBucketArn"]
    role_arn = _make_role(ctx, vbucket_arn)

    s3v.create_index(
        vectorBucketName=vbucket, indexName="chunks", dataType="float32",
        dimension=_DIMENSION, distanceMetric="cosine",
    )
    ctx.on_cleanup(_teardown(
        lambda: s3v.delete_index(vectorBucketName=vbucket, indexName="chunks"), "NotFoundException"
    ))
    index_arn = s3v.get_index(vectorBucketName=vbucket, indexName="chunks")["index"]["indexArn"]

    kb_id = _create_kb(ctx, agent, {
        "name": ctx.unique_name("sim2real-kbrar-kb-"),
        "roleArn": role_arn,
        "knowledgeBaseConfiguration": {
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBED_MODEL}",
            },
        },
        "storageConfiguration": {
            "type": "S3_VECTORS",
            "s3VectorsConfiguration": {"vectorBucketArn": vbucket_arn, "indexArn": index_arn},
        },
        "tags": {"sim2real": CHECK[:250]},
    })

    def _drop_kb(kid=kb_id):
        _teardown(lambda: agent.delete_knowledge_base(knowledgeBaseId=kid), "ResourceNotFoundException")()
        _until_gone(ctx, lambda: agent.get_knowledge_base(knowledgeBaseId=kid),
                    "ResourceNotFoundException", "knowledge base deleted")

    ctx.on_cleanup(_drop_kb)
    _wait(ctx, lambda: agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
          lambda s: s == "ACTIVE", _KB_READY_S, "knowledge base ACTIVE")

    ds_id = agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-kbrar-ds-"),
        dataSourceConfiguration={"type": "CUSTOM"},
        dataDeletionPolicy="RETAIN",
    )["dataSource"]["dataSourceId"]

    def _drop_ds(kid=kb_id, did=ds_id):
        _teardown(lambda: agent.delete_data_source(knowledgeBaseId=kid, dataSourceId=did),
                  "ResourceNotFoundException")()
        _until_gone(ctx, lambda: agent.get_data_source(knowledgeBaseId=kid, dataSourceId=did),
                    "ResourceNotFoundException", "data source deleted")

    ctx.on_cleanup(_drop_ds)
    _wait(ctx, lambda: agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]["status"],
          lambda s: s == "AVAILABLE", _SOURCE_READY_S, "data source AVAILABLE")

    nonce = ctx.unique_name("n").replace("-", "")
    first = {f"{topic}-{nonce}": text.format(t=nonce) for topic, text in _TOPICS.items()}
    _ingest(agent, kb_id, ds_id, first)
    _await_indexed(ctx, agent, kb_id, ds_id, list(first))

    target = f"harbor-{nonce}"
    ranked = _wait(
        ctx, lambda: _ranked_ids(_retrieve(runtime, kb_id, first[target]), set(first)),
        lambda ids: target in ids, _VISIBLE_S, f"Retrieve listing {target!r}",
    )
    assert ranked[0] == target, f"querying a document's own text ranked {ranked!r}; expected {target!r} first"
    assert len(ranked) == len(set(ranked)) == len(first), (
        f"{len(first)} single-chunk documents yielded {len(ranked)} results ({len(set(ranked))} distinct)"
    )

    # A document written into the now-populated index is retrievable just after it is INDEXED.
    late_id = f"bakery-{nonce}"
    late = {late_id: _LATE_TOPIC.format(t=nonce)}
    _ingest(agent, kb_id, ds_id, late)
    _await_indexed(ctx, agent, kb_id, ds_id, [late_id])
    everything = {**first, **late}
    ranked = _wait(
        ctx, lambda: _ranked_ids(_retrieve(runtime, kb_id, late[late_id]), set(everything)),
        lambda ids: late_id in ids, _VISIBLE_S, f"Retrieve listing {late_id!r}",
    )
    assert ranked[0] == late_id, f"querying the late document's text ranked {ranked!r}; expected {late_id!r} first"
    assert sorted(ranked) == sorted(everything), (
        f"after the second write Retrieve returned {len(ranked)} of the {len(everything)} documents"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
