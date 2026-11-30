"""bedrock-kb-opensearchserverless-field-mapping-positive."""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any

import botocore

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "bedrock-kb-opensearchserverless-field-mapping-positive"
GROUP = "data-format"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

# Deliberately non-default field names to prove the KB honors the *configured*
# mapping rather than hardcoded "vector"/"text"/"metadata" field names.
VECTOR_FIELD = "kb_embedding"
TEXT_FIELD = "kb_passage"
METADATA_FIELD = "kb_source_meta"
EMBED_DIMS = 1536


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "concern:representation",
    "dp:api",
    "dp:native",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """The knowledge base's vector/text/metadata field mapping is the exact shape written into
    OpenSearch Serverless: the vector has the configured dimension, the text field the source
    content, and the metadata field the source document reference."""
    coll_name = _aoss_name(ctx, "sim2real-fmt")
    role_name = ctx.unique_name("sim2real-kb-role-")
    role_arn = _create_kb_role(ctx, role_name)
    _create_encryption_policy(ctx, coll_name)
    vpce_id = _create_private_vpc_endpoint(ctx)
    _create_network_policy(ctx, coll_name, vpce_id)
    _create_data_access_policy(ctx, coll_name, [role_arn, _caller_arn(ctx)])

    coll = _create_vectorsearch_collection(ctx, coll_name)
    detail = _wait_collection_active(ctx, coll["id"])
    _wait_vpc_endpoint_active(ctx, vpce_id)
    collection_arn = detail["arn"]
    endpoint = detail["collectionEndpoint"]

    index_name = _aoss_name(ctx, "sim2real-fmix")
    field_mapping = {
        "vectorField": VECTOR_FIELD,
        "textField": TEXT_FIELD,
        "metadataField": METADATA_FIELD,
    }
    search_client = _make_search_client(ctx, endpoint)
    _create_vector_index(ctx, search_client, index_name, field_mapping)
    _wait_index_visible(search_client, index_name)

    kb_name = ctx.unique_name("sim2real-kb-")
    kb = _create_knowledge_base(
        ctx, kb_name, role_arn, collection_arn, index_name, field_mapping
    )
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(
        lambda: ctx.client("bedrock-agent").delete_knowledge_base(knowledgeBaseId=kb_id)
    )
    kb_after_wait = _wait_kb_status(ctx, kb_id, {"ACTIVE", "FAILED"})
    assert kb_after_wait["status"] == "ACTIVE", (
        f"knowledge base did not become ACTIVE: {kb_after_wait}"
    )

    bucket, key, body = _create_s3_source_bucket(ctx)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    ds = _create_s3_data_source(ctx, kb_id, bucket_arn, ctx.unique_name("sim2real-ds-"))
    ds_id = ds["dataSourceId"]
    ctx.on_cleanup(
        lambda: ctx.client("bedrock-agent").delete_data_source(
            knowledgeBaseId=kb_id, dataSourceId=ds_id
        )
    )

    job = _start_ingestion_and_wait(ctx, kb_id, ds_id)
    assert job["status"] == "COMPLETE", f"ingestion job did not complete: {job}"

    # AOSS manages refresh itself (no _refresh API); a written document is searchable in seconds.
    result = _poll_until(
        lambda: search_client.search(
            index=index_name, body={"query": {"match_all": {}}}
        ),
        lambda resp: resp["hits"]["total"]["value"] >= 1,
        timeout_s=120,
        interval_s=5,
    )
    source = result["hits"]["hits"][0]["_source"]

    assert VECTOR_FIELD in source, (
        f"configured vector field {VECTOR_FIELD!r} missing from search hit: {list(source)}"
    )
    assert (
        isinstance(source[VECTOR_FIELD], list)
        and len(source[VECTOR_FIELD]) == EMBED_DIMS
    ), (
        f"vector field has wrong dimensionality: {len(source.get(VECTOR_FIELD, []))} != {EMBED_DIMS}"
    )
    assert all(isinstance(v, (int, float)) for v in source[VECTOR_FIELD]), (
        "vector field contains non-numeric entries"
    )

    assert TEXT_FIELD in source, (
        f"configured text field {TEXT_FIELD!r} missing from search hit: {list(source)}"
    )
    assert body.split(": ")[-1].rstrip(".") in source[TEXT_FIELD], (
        "text field does not carry the source document content"
    )

    assert METADATA_FIELD in source, (
        f"configured metadata field {METADATA_FIELD!r} missing from search hit: {list(source)}"
    )
    metadata_blob = (
        json.dumps(source[METADATA_FIELD])
        if not isinstance(source[METADATA_FIELD], str)
        else source[METADATA_FIELD]
    )
    assert bucket in metadata_blob or key in metadata_blob, (
        "metadata field does not reference the source S3 object"
    )


def _wait_index_visible(search_client, index_name: str, timeout_s: float = 240.0) -> None:
    """Block until the just-created index is READABLE, not merely accepted.

    AOSS acknowledges indices.create before the index is queryable, and CreateKnowledgeBase can
    answer "no such index" for an index whose create just returned success. Poll the index's own
    existence and let it settle before handing the name to Bedrock.
    """
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if search_client.indices.exists(index=index_name):
                # One settle interval: `exists` can flip true a beat before a search on the index
                # succeeds, and Bedrock reads it through its own role.
                time.sleep(2)
                return
        except Exception as exc:  # noqa: BLE001 - propagation, not a fidelity signal
            last_exc = exc
        time.sleep(5)
    raise AssertionError(
        f"index {index_name!r} never became visible within {timeout_s}s"
        + (f" (last error: {last_exc})" if last_exc else "")
    )



def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"condition never became true within {timeout_s}s; last observed: {last}"
    )


def _aoss_name(ctx: Any, prefix: str) -> str:
    raw = ctx.unique_name(prefix).lower()
    raw = "".join(c if (c.isalnum() or c == "-") else "-" for c in raw)
    return raw[:32].rstrip("-")


def _caller_arn(ctx: Any) -> str:
    return ctx.client("sts").get_caller_identity()["Arn"]


def _create_kb_role(ctx: Any, name: str) -> str:
    iam = ctx.client("iam")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=name,
        PolicyName="sim2real-inline",
        PolicyDocument=json.dumps(policy_doc),
    )
    return role["Arn"]


def _delete_role(ctx: Any, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_encryption_policy(ctx: Any, coll_name: str) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-enc")
    policy = json.dumps(
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{coll_name}"]}
            ],
            "AWSOwnedKey": True,
        }
    )
    client.create_security_policy(name=name, type="encryption", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "encryption"))


def _create_network_policy(ctx: Any, coll_name: str, vpce_id: str) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-net")
    policy = json.dumps(
        [
            {
                "Description": "private access through the check's VPC endpoint and for Bedrock",
                "Rules": [
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{coll_name}"],
                    },
                ],
                "AllowFromPublic": False,
                "SourceVPCEs": [vpce_id],
                "SourceServices": ["bedrock.amazonaws.com"],
            }
        ]
    )
    client.create_security_policy(name=name, type="network", policy=policy)
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name, "network"))


def _delete_security_policy(ctx: Any, name: str, type_: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_security_policy(name=name, type=type_)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_data_access_policy(
    ctx: Any, coll_name: str, principal_arns: list[str]
) -> None:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-dap")
    policy = json.dumps(
        [
            {
                "Rules": [
                    {
                        "ResourceType": "index",
                        "Resource": [f"index/{coll_name}/*"],
                        "Permission": [
                            "aoss:CreateIndex",
                            "aoss:DescribeIndex",
                            "aoss:UpdateIndex",
                            "aoss:DeleteIndex",
                            "aoss:ReadDocument",
                            "aoss:WriteDocument",
                        ],
                    },
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{coll_name}"],
                        "Permission": [
                            "aoss:CreateCollectionItems",
                            "aoss:DescribeCollectionItems",
                            "aoss:UpdateCollectionItems",
                        ],
                    },
                ],
                "Principal": principal_arns,
            }
        ]
    )
    client.create_access_policy(name=name, type="data", policy=policy)
    ctx.on_cleanup(lambda: _delete_access_policy(ctx, name))


def _delete_access_policy(ctx: Any, name: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_access_policy(name=name, type="data")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_vectorsearch_collection(ctx: Any, name: str) -> dict[str, str]:
    client = ctx.client("opensearchserverless")
    resp = client.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )
    coll_id = resp["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, coll_id))
    return {"id": coll_id}


def _delete_collection(ctx: Any, coll_id: str) -> None:
    try:
        ctx.client("opensearchserverless").delete_collection(id=coll_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_collection_active(
    ctx: Any, coll_id: str, timeout_s: float = 600.0
) -> dict[str, Any]:
    client = ctx.client("opensearchserverless")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        detail = client.batch_get_collection(ids=[coll_id])["collectionDetails"][0]
        if detail["status"] == "ACTIVE":
            return detail
        if detail["status"] == "FAILED":
            raise AssertionError(f"collection creation failed: {detail}")
        time.sleep(2)
    raise AssertionError("collection never became ACTIVE within timeout")


def _make_search_client(ctx: Any, endpoint: str, timeout: int = 30):
    from opensearchpy import OpenSearch, RequestsHttpConnection
    # Sign the data-plane calls with the credentials of a ctx-built client, so they run as
    # the same identity the collection's data access policy grants.
    credentials = ctx.client("opensearchserverless")._request_signer._credentials
    try:
        from opensearchpy import AWSV4SignerAuth

        auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
    except ImportError:
        from requests_aws4auth import AWS4Auth

        frozen = credentials.get_frozen_credentials()
        auth = AWS4Auth(
            frozen.access_key,
            frozen.secret_key,
            ctx.region,
            "aoss",
            session_token=frozen.token,
        )
    # The collection endpoint the target published, at its own scheme, host and port; the route
    # headers name the collection when the target serves it at its own endpoint.
    url, route_headers = ctx.endpoint_route(endpoint)
    target = urllib.parse.urlsplit(url)
    secure = target.scheme == "https"
    verify = ctx.http_verify
    return OpenSearch(
        hosts=[{"host": target.hostname, "port": target.port or (443 if secure else 80)}],
        http_auth=auth,
        use_ssl=secure,
        verify_certs=verify is not False,
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=timeout,
        max_retries=0,
        retry_on_timeout=False,
    )


def _create_vector_index(
    ctx: Any,
    search_client: Any,
    index_name: str,
    field_mapping: dict[str, str],
    dims: int = EMBED_DIMS,
) -> None:
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                field_mapping["vectorField"]: {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                field_mapping["textField"]: {"type": "text"},
                field_mapping["metadataField"]: {"type": "text"},
            }
        },
    }
    last_exc: Exception | None = None
    # A new data access rule can take minutes to propagate, answering 403 Forbidden until then;
    # the poll returns as soon as the create is accepted.
    left = ctx.time_left()
    deadline = time.monotonic() + (360.0 if left is None else max(1.0, min(360.0, left - 5.0)))
    while True:
        try:
            search_client.indices.create(index=index_name, body=body)
            return
        except Exception as exc:  # noqa: BLE001 - data access rule propagation is eventually consistent
            last_exc = exc
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    raise AssertionError(f"could not create vector index after retries: {last_exc}")


def _create_knowledge_base(
    ctx: Any,
    name: str,
    role_arn: str,
    collection_arn: str,
    index_name: str,
    field_mapping: dict[str, str],
    timeout_s: float = 180.0,
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = bedrock_agent.create_knowledge_base(
                name=name,
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1"
                    },
                },
                storageConfiguration={
                    "type": "OPENSEARCH_SERVERLESS",
                    "opensearchServerlessConfiguration": {
                        "collectionArn": collection_arn,
                        "vectorIndexName": index_name,
                        "fieldMapping": field_mapping,
                    },
                },
                tags={"sim2real": CHECK},
            )
            return resp["knowledgeBase"]
        except botocore.exceptions.ClientError as exc:
            last_err = exc
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            if code == "ValidationException" and ("assume" in msg or "role" in msg):
                time.sleep(2)
                continue
            raise
    raise last_err  # type: ignore[misc]


def _wait_kb_status(
    ctx: Any, kb_id: str, target_statuses: set[str], timeout_s: float = 180.0
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        kb = bedrock_agent.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
        if kb["status"] in target_statuses:
            return kb
        time.sleep(5)
    raise AssertionError(f"knowledge base never reached {target_statuses}")


def _create_s3_source_bucket(ctx: Any, key: str = "doc.txt") -> tuple[str, str, str]:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-kb-src-")
    body = "Field mapping verification content: sim2real-fidelity-marker-quokka-piano."
    # us-east-1 rejects an explicit LocationConstraint on CreateBucket; every other region requires one.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    s3.put_object(Bucket=bucket, Key=key, Body=body.encode())
    return bucket, key, body


def _empty_and_delete_bucket(ctx: Any, bucket: str) -> None:
    s3 = ctx.client("s3")
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_s3_data_source(
    ctx: Any, kb_id: str, bucket_arn: str, name: str
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    resp = bedrock_agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=name,
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": bucket_arn},
        },
    )
    return resp["dataSource"]


def _start_ingestion_and_wait(
    ctx: Any, kb_id: str, ds_id: str, timeout_s: float = 600.0
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    job = bedrock_agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)[
        "ingestionJob"
    ]
    job_id = job["ingestionJobId"]
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        job = bedrock_agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"]
        if job["status"] in ("COMPLETE", "FAILED"):
            return job
        time.sleep(2)
    raise AssertionError("ingestion job never reached a terminal state")


#: OpenSearch Serverless VPC endpoints usually turn ACTIVE within a few minutes of their create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0
#: The suite's cleanup budget (900 s) less a margin; every endpoint teardown of a run shares it.
_VPCE_TEARDOWN_S = 840.0


def _create_private_vpc_endpoint(ctx) -> str:
    """An OpenSearch Serverless VPC endpoint in the run network's private subnets; its group admits
    tcp/443 only from the in-VPC runner. Teardowns delete both."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    aoss = ctx.client("opensearchserverless")

    held: list[float] = []

    def until() -> float:
        if not held:
            held.append(time.monotonic() + _VPCE_TEARDOWN_S)
        return held[0]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real OpenSearch Serverless VPC endpoint",
        VpcId=net.vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "true"}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_vpce_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        "DependencyViolation", until(),
    ))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(443)],
    )
    vpce_id = aoss.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-vpce-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids,
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def delete_vpce() -> None:
        _retry_vpce_delete(
            lambda: aoss.delete_vpc_endpoint(id=vpce_id), "ResourceNotFoundException",
            "ConflictException", until(),
        )
        while details := aoss.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails"):
            if time.monotonic() >= until():
                raise RuntimeError(f"VPC endpoint {vpce_id} still exists after its delete: {details}")
            time.sleep(2)

    ctx.on_cleanup(delete_vpce)
    return vpce_id


def _wait_vpc_endpoint_active(ctx, vpce_id: str) -> None:
    """Poll BatchGetVpcEndpoint every 2 s until the endpoint is ACTIVE; FAILED raises."""
    aoss = ctx.client("opensearchserverless")
    left = ctx.time_left()
    deadline = time.monotonic() + (
        _VPCE_ACTIVE_TIMEOUT_S if left is None else max(1.0, min(_VPCE_ACTIVE_TIMEOUT_S, left - 5.0))
    )
    while True:
        details = aoss.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails", [])
        if details and details[0]["status"] == "ACTIVE":
            return
        if (details and details[0]["status"] == "FAILED") or time.monotonic() >= deadline:
            raise AssertionError(f"VPC endpoint {vpce_id} did not become ACTIVE: {details}")
        time.sleep(2)


def _retry_vpce_delete(delete, gone_code: str, busy_code: str, deadline: float) -> None:
    """Run one teardown delete: its not-found code is done, its in-use code retries every 2 s to
    the deadline, anything else raises."""
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone_code:
                return
            if code != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
