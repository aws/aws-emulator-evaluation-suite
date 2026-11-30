"""bedrock-kb-opensearchserverless-data-access-policy-missing-negative."""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any

import botocore

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "bedrock-kb-opensearchserverless-data-access-policy-missing-negative"
GROUP = "permission-boundary"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

VECTOR_FIELD = "vector_field"
TEXT_FIELD = "text_field"
METADATA_FIELD = "metadata_field"
EMBED_DIMS = 1536
#: CreateKnowledgeBase's refusal when the KB role cannot read the index it names.
STORAGE_REFUSAL = (
    "The knowledge base storage configuration provided is invalid... Dependency error document "
    "status code: 403, error message: Bad Authorization"
)


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "cap:c4",
    "cap:c7",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "dp:native",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """Without an OpenSearch Serverless data access policy granting the knowledge base role access to the
    index, CreateKnowledgeBase refuses the storage configuration; adding only that grant makes the same
    request succeed and an ingestion job write vectors into the index."""
    coll_name = _aoss_name(ctx, "sim2real-dap")
    role_name = ctx.unique_name("sim2real-kb-role-")
    role_arn = _create_kb_role(ctx, role_name)
    caller_arn = _caller_arn(ctx)

    _create_encryption_policy(ctx, coll_name)
    vpce_id = _create_private_vpc_endpoint(ctx)
    _create_network_policy(ctx, coll_name, vpce_id)
    # Grant ONLY the harness's own identity data access -- deliberately omit the KB
    # role, so index setup by the harness works but the KB role has no grant at all.
    dap_name = _create_data_access_policy(ctx, coll_name, [caller_arn])

    coll = _create_vectorsearch_collection(ctx, coll_name)
    detail = _wait_collection_active(ctx, coll["id"])
    _wait_vpc_endpoint_active(ctx, vpce_id)
    collection_arn = detail["arn"]
    endpoint = detail["collectionEndpoint"]

    index_name = _aoss_name(ctx, "sim2real-dapix")
    search_client = _make_search_client(ctx, endpoint)
    _create_vector_index(ctx, search_client, index_name)
    _wait_index_visible(search_client, index_name)

    # --- negative: the KB role has no data access grant, so the storage configuration is refused ---
    kb_name = ctx.unique_name("sim2real-kb-")
    try:
        kb = _create_knowledge_base(ctx, kb_name, role_arn, collection_arn, index_name)
    except botocore.exceptions.ClientError as exc:
        code = exc.response["Error"]["Code"]
        msg = exc.response["Error"].get("Message", "")
        assert code == "ValidationException", f"expected ValidationException, got {code}: {msg}"
        assert msg == STORAGE_REFUSAL, f"unexpected refusal message: {msg!r}"
    else:
        kb_id = kb["knowledgeBaseId"]
        ctx.on_cleanup(
            lambda: ctx.client("bedrock-agent").delete_knowledge_base(knowledgeBaseId=kb_id)
        )
        raise AssertionError(
            f"CreateKnowledgeBase accepted an index its role has no data access grant for: {kb}"
        )

    # --- positive control: add the missing grant, retry, and it must now succeed ---
    ctx.client("opensearchserverless").update_access_policy(
        name=dap_name,
        type="data",
        policyVersion=ctx.client("opensearchserverless").get_access_policy(
            name=dap_name, type="data"
        )["accessPolicyDetail"]["policyVersion"],
        policy=json.dumps(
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
                    "Principal": [caller_arn, role_arn],
                }
            ]
        ),
    )

    # The grant propagates to the data plane over a few minutes; until then the refusal repeats.
    kb = _create_knowledge_base(
        ctx, kb_name, role_arn, collection_arn, index_name, timeout_s=600.0, retry_storage=True
    )
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(
        lambda: ctx.client("bedrock-agent").delete_knowledge_base(knowledgeBaseId=kb_id)
    )
    kb_after_wait = _wait_kb_status(ctx, kb_id, {"ACTIVE", "FAILED"})
    assert kb_after_wait["status"] == "ACTIVE", (
        f"knowledge base did not become ACTIVE once its role was granted: {kb_after_wait}"
    )

    bucket, key, _ = _create_s3_source_bucket(ctx)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    ds = _create_s3_data_source(ctx, kb_id, bucket_arn, ctx.unique_name("sim2real-ds-"))
    ds_id = ds["dataSourceId"]
    ctx.on_cleanup(
        lambda: ctx.client("bedrock-agent").delete_data_source(
            knowledgeBaseId=kb_id, dataSourceId=ds_id
        )
    )

    completed_job = _start_ingestion_and_wait(
        ctx, kb_id, ds_id, timeout_s=600.0, poll_delay=15.0
    )
    assert completed_job["status"] == "COMPLETE", (
        f"ingestion failed after granting data access: {completed_job}"
    )
    # AOSS manages refresh itself (no _refresh API); a written document is searchable in seconds.
    deadline = time.monotonic() + 120
    count_after = 0
    while time.monotonic() < deadline:
        count_after = search_client.count(
            index=index_name, body={"query": {"match_all": {}}}
        )["count"]
        if count_after >= 1:
            break
        time.sleep(2)
    assert count_after >= 1, (
        "expected documents to be written once the KB role was granted data access"
    )


def _wait_index_visible(search_client, index_name: str, timeout_s: float = 240.0) -> None:
    """Block until the just-created index is readable, not merely accepted: until then Bedrock's
    read of it answers "no such index" whatever the grants are."""
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            if search_client.indices.exists(index=index_name):
                # fixed-wait: Bedrock's own read of a new index lags HEAD, and no API reports it ready
                time.sleep(10)
                return
        except Exception as exc:  # noqa: BLE001 - propagation, not a fidelity signal
            last_exc = exc
        time.sleep(5)
    raise AssertionError(
        f"index {index_name!r} never became visible within {timeout_s}s"
        + (f" (last error: {last_exc})" if last_exc else "")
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
) -> str:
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
    return name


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
    # Sign with the check's own credentials from a ctx client: the data access policy grants
    # that principal, and an ambient boto3.Session() may resolve another identity.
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
    ctx: Any, search_client: Any, index_name: str, dims: int = EMBED_DIMS
) -> None:
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                VECTOR_FIELD: {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                TEXT_FIELD: {"type": "text"},
                METADATA_FIELD: {"type": "text"},
            }
        },
    }
    last_exc: Exception | None = None
    deadline = time.monotonic() + min(120, ctx.time_left())
    while time.monotonic() < deadline:
        try:
            search_client.indices.create(index=index_name, body=body)
            return
        except Exception as exc:  # noqa: BLE001 - data access rule propagation is eventually consistent
            last_exc = exc
            time.sleep(2)
    raise AssertionError(f"could not create vector index after retries: {last_exc}")


def _create_knowledge_base(
    ctx: Any,
    name: str,
    role_arn: str,
    collection_arn: str,
    index_name: str,
    timeout_s: float = 180.0,
    retry_storage: bool = False,
) -> dict[str, Any]:
    bedrock_agent = ctx.client("bedrock-agent")
    field_mapping = {
        "vectorField": VECTOR_FIELD,
        "textField": TEXT_FIELD,
        "metadataField": METADATA_FIELD,
    }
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
            if code == "ValidationException" and (
                "assume" in msg or "role" in msg
                or (retry_storage and "storage configuration" in msg)
            ):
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
    body = "Data access policy negative-check fixture document."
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
    ctx: Any, kb_id: str, ds_id: str, timeout_s: float = 600.0, poll_delay: float = 10.0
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
        time.sleep(poll_delay)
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
