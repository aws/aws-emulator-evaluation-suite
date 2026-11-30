"""ingestion-job-timestamp-precision-preserved."""
from __future__ import annotations

import json
import re
import time
from urllib.parse import urlsplit

from behavioral_harness import tags

CHECK = "ingestion-job-timestamp-precision-preserved"
GROUP = "server-side"
SERVICES = ["bedrock-agent"]

EMBEDDING_DIM = 1024


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """GetIngestionJob and ListIngestionJobs return the same job's startedAt/updatedAt with
    identical sub-second precision: the two read paths agree to the microsecond."""
    bedrock = ctx.client("bedrock-agent")
    kb = _create_vector_knowledge_base(ctx)
    kb_id = kb["id"]
    bucket_arn = _create_source_bucket(ctx, kb["role_arn"])

    data_source = bedrock.create_data_source(
        knowledgeBaseId=kb_id,
        name=_slug(ctx, "sim2real-ds-s3-", max_len=40),
        dataSourceConfiguration={"type": "S3", "s3Configuration": {"bucketArn": bucket_arn}},
    )["dataSource"]
    ds_id = data_source["dataSourceId"]
    ctx.on_cleanup(lambda: bedrock.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id))
    _poll_data_source_available(ctx, kb_id, ds_id)

    start_resp = bedrock.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    job_id = start_resp["ingestionJob"]["ingestionJobId"]

    final_job = _poll_ingestion_job(ctx, kb_id, ds_id, job_id)
    assert final_job["status"] == "COMPLETE", final_job

    got = bedrock.get_ingestion_job(
        knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
    )["ingestionJob"]

    listed_summaries = bedrock.list_ingestion_jobs(knowledgeBaseId=kb_id, dataSourceId=ds_id)[
        "ingestionJobSummaries"
    ]
    listed = next(s for s in listed_summaries if s["ingestionJobId"] == job_id)

    # Both read paths must report byte-for-byte the same instant, not just the same
    # second -- a lossy emulator that rounds one path to whole seconds and not the
    # other would fail this even though both "look" correct individually.
    assert got["startedAt"] == listed["startedAt"], (
        f"GetIngestionJob startedAt {got['startedAt']!r} != "
        f"ListIngestionJobs startedAt {listed['startedAt']!r}"
    )
    assert got["updatedAt"] == listed["updatedAt"], (
        f"GetIngestionJob updatedAt {got['updatedAt']!r} != "
        f"ListIngestionJobs updatedAt {listed['updatedAt']!r}"
    )
    assert got["startedAt"].microsecond == listed["startedAt"].microsecond, (
        f"startedAt microsecond mismatch: get={got['startedAt'].microsecond} "
        f"list={listed['startedAt'].microsecond}"
    )
    assert got["updatedAt"] >= got["startedAt"], (
        f"updatedAt {got['updatedAt']!r} is before startedAt {got['startedAt']!r}"
    )


def _slug(ctx, prefix: str, max_len: int = 32) -> str:
    name = ctx.unique_name(prefix).lower()
    name = re.sub(r"[^a-z0-9-]", "-", name)
    name = re.sub(r"-+", "-", name).strip("-")
    return name[:max_len].rstrip("-")


def _retry_access_denied(fn, attempts: int = 10, delay: float = 6.0):
    from botocore.exceptions import ClientError

    last_error = None
    for _ in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in ("AccessDeniedException", "ValidationException"):
                last_error = exc
                time.sleep(delay)
                continue
            raise
    raise last_error


def _create_kb_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-kb-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    resp = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust_policy),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    role_arn = resp["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    inline_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["bedrock:InvokeModel"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="kb-access", PolicyDocument=json.dumps(inline_policy))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access"))
    # No fixed propagation sleep here: _retry_access_denied below bounds the wait for
    # this role's IAM propagation with a real deadline (up to 60s of retries) instead
    # of guessing a delay, and the AOSS collection provisioning that runs first already
    # burns minutes of real wall clock.
    return role_arn


def _create_source_bucket(ctx, role_arn: str) -> str:
    s3 = ctx.client("s3")
    bucket = _slug(ctx, "sim2real-bedrock-src-", max_len=63)
    # us-east-1 rejects CreateBucket with a LocationConstraint at all (region-pinned quirk
    # of the API, not a hardcoded-region shortcut); every other region requires it.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: s3.delete_bucket(Bucket=bucket))
    return f"arn:aws:s3:::{bucket}"


def _create_aoss_collection(ctx, role_arn: str, caller_arn: str) -> dict:
    aoss = ctx.client("opensearchserverless")
    cname = _slug(ctx, "sim2real-kbv-", max_len=28)

    aoss.create_security_policy(
        name=f"{cname}-enc",
        type="encryption",
        policy=json.dumps({
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{cname}"]}],
            "AWSOwnedKey": True,
        }),
    )
    ctx.on_cleanup(lambda: aoss.delete_security_policy(name=f"{cname}-enc", type="encryption"))

    # The VPC endpoint admits the in-VPC runner; Bedrock reaches the collection as a source service.
    vpce_id = _private_vpc_endpoint(ctx)

    aoss.create_security_policy(
        name=f"{cname}-net",
        type="network",
        policy=json.dumps([{
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{cname}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
            "SourceServices": ["bedrock.amazonaws.com"],
        }]),
    )
    ctx.on_cleanup(lambda: aoss.delete_security_policy(name=f"{cname}-net", type="network"))

    aoss.create_access_policy(
        name=f"{cname}-data",
        type="data",
        policy=json.dumps([{
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{cname}"], "Permission": ["aoss:*"]},
                {"ResourceType": "index", "Resource": [f"index/{cname}/*"], "Permission": ["aoss:*"]},
            ],
            "Principal": [role_arn, caller_arn],
        }]),
    )
    ctx.on_cleanup(lambda: aoss.delete_access_policy(name=f"{cname}-data", type="data"))

    created = aoss.create_collection(
        name=cname, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )
    collection_id = created["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: aoss.delete_collection(id=collection_id))

    deadline = time.monotonic() + 600.0
    while time.monotonic() < deadline:
        details = aoss.batch_get_collection(ids=[collection_id])["collectionDetails"]
        if details and details[0]["status"] == "ACTIVE":
            return {
                "endpoint": details[0]["collectionEndpoint"].replace("https://", ""),
                "arn": details[0]["arn"],
                "name": cname,
            }
        if details and details[0]["status"] == "FAILED":
            raise AssertionError(f"AOSS collection {cname} FAILED: {details[0]}")
        time.sleep(2)
    raise AssertionError(f"AOSS collection {cname} never reached ACTIVE")


def _create_vector_index(ctx, endpoint: str, index_name: str, dimension: int) -> None:
    from opensearchpy import OpenSearch, RequestsHttpConnection
    from opensearchpy.helpers.signer import AWSV4SignerAuth
    from botocore.credentials import Credentials

    # Sign as ctx.client signs: a runner may hold that identity in a session, not as keys.
    frozen = ctx.client("opensearchserverless")._request_signer._credentials.get_frozen_credentials()
    credentials = Credentials(frozen.access_key, frozen.secret_key, frozen.token)
    auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
    target_url, route_headers = ctx.endpoint_route(endpoint)
    target = urlsplit(target_url)
    client = OpenSearch(
        hosts=[{"host": target.hostname, "port": target.port or (443 if target.scheme == "https" else 80)}],
        http_auth=auth,
        use_ssl=target.scheme == "https",
        verify_certs=True,
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=60,
    )
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                "bedrock-knowledge-base-default-vector": {
                    "type": "knn_vector",
                    "dimension": dimension,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                "AMAZON_BEDROCK_TEXT_CHUNK": {"type": "text"},
                "AMAZON_BEDROCK_METADATA": {"type": "text", "index": False},
            }
        },
    }
    last_exc = None
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(1.0, min(120.0, left - 5.0)))
    while True:
        try:
            client.indices.create(index=index_name, body=body)
            return
        except Exception as exc:  # noqa: BLE001 - AOSS data-plane access can lag policy propagation
            last_exc = exc
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    raise AssertionError(f"could not create AOSS vector index {index_name}: {last_exc}")


def _create_vector_knowledge_base(ctx) -> dict:
    bedrock = ctx.client("bedrock-agent")
    sts = ctx.client("sts")
    caller_arn = _policy_principal(ctx, sts.get_caller_identity()["Arn"])

    role_arn = _create_kb_role(ctx)
    collection = _create_aoss_collection(ctx, role_arn, caller_arn)
    index_name = _slug(ctx, "sim2real-idx-", max_len=28)
    _create_vector_index(ctx, collection["endpoint"], index_name, EMBEDDING_DIM)

    kb_config = {
        "type": "VECTOR",
        "vectorKnowledgeBaseConfiguration": {
            "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v2:0",
            "embeddingModelConfiguration": {
                "bedrockEmbeddingModelConfiguration": {"dimensions": EMBEDDING_DIM}
            },
        },
    }
    storage_config = {
        "type": "OPENSEARCH_SERVERLESS",
        "opensearchServerlessConfiguration": {
            "collectionArn": collection["arn"],
            "vectorIndexName": index_name,
            "fieldMapping": {
                "vectorField": "bedrock-knowledge-base-default-vector",
                "textField": "AMAZON_BEDROCK_TEXT_CHUNK",
                "metadataField": "AMAZON_BEDROCK_METADATA",
            },
        },
    }

    created = _retry_access_denied(
        lambda: bedrock.create_knowledge_base(
            name=_slug(ctx, "sim2real-kb-", max_len=40),
            roleArn=role_arn,
            knowledgeBaseConfiguration=kb_config,
            storageConfiguration=storage_config,
            tags={"sim2real": CHECK},
        )
    )["knowledgeBase"]
    kb_id = created["knowledgeBaseId"]
    ctx.on_cleanup(lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id))

    deadline = time.monotonic() + 300.0
    kb = created
    while time.monotonic() < deadline and kb["status"] not in ("ACTIVE", "FAILED"):
        time.sleep(2)
        kb = bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]
    if kb["status"] != "ACTIVE":
        raise AssertionError(f"knowledge base {kb_id} never reached ACTIVE: {kb}")

    return {"id": kb_id, "arn": kb["knowledgeBaseArn"], "role_arn": role_arn, "caller_arn": caller_arn}


def _poll_data_source_available(ctx, kb_id: str, ds_id: str, timeout_s: float = 120.0) -> None:
    bedrock = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        ds = bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"]
        if ds["status"] == "AVAILABLE":
            return
        time.sleep(3)
    raise AssertionError(f"data source {ds_id} never became AVAILABLE")


def _poll_ingestion_job(ctx, kb_id: str, ds_id: str, job_id: str, timeout_s: float = 180.0) -> dict:
    bedrock = ctx.client("bedrock-agent")
    deadline = time.monotonic() + timeout_s
    job = None
    while time.monotonic() < deadline:
        job = bedrock.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"]
        if job["status"] in ("COMPLETE", "FAILED"):
            return job
        time.sleep(5)
    raise AssertionError(f"ingestion job {job_id} never reached a terminal status, last={job}")


#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0
#: The suite's cleanup budget, shared by the VPC endpoint's and its security group's teardowns.
_VPCE_CLEANUP_S = 900.0


def _private_vpc_endpoint(ctx) -> str:
    """An OpenSearch Serverless VPC endpoint in the run's private subnets whose security group
    admits only the in-VPC runner on 443; the collection's network policy admits only it."""
    aoss = ctx.client("opensearchserverless")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    cleanup_by: list[float] = []

    def deadline() -> float:
        if not cleanup_by:
            cleanup_by.append(time.monotonic() + _VPCE_CLEANUP_S)
        return cleanup_by[0]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearch serverless vpc endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound", "DependencyViolation", deadline()
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    vpce_id = aoss.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-aoss-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids[:2],
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _delete_vpc_endpoint() -> None:
        by = deadline()
        _delete_retrying(
            lambda: aoss.delete_vpc_endpoint(id=vpce_id), "ResourceNotFoundException", "ConflictException", by
        )
        while True:
            if not aoss.batch_get_vpc_endpoint(ids=[vpce_id])["vpcEndpointDetails"]:
                return
            if time.monotonic() >= by:
                raise RuntimeError(f"VPC endpoint {vpce_id} still exists at the cleanup deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_vpc_endpoint)
    left = ctx.time_left()
    active_by = time.monotonic() + (_VPCE_ACTIVE_TIMEOUT_S if left is None else min(_VPCE_ACTIVE_TIMEOUT_S, left))
    while True:
        details = aoss.batch_get_vpc_endpoint(ids=[vpce_id])["vpcEndpointDetails"]
        status = details[0]["status"] if details else None
        if status == "ACTIVE":
            return vpce_id
        if status == "FAILED" or time.monotonic() >= active_by:
            raise AssertionError(f"VPC endpoint {vpce_id} is {status}, not ACTIVE")
        time.sleep(2)


def _delete_retrying(delete, gone_code, busy_code, deadline) -> None:
    """Run a teardown's delete: return on gone_code, retry busy_code every 2 s to the deadline,
    raise everything else."""
    from botocore.exceptions import ClientError

    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == gone_code:
                return
            if code != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
