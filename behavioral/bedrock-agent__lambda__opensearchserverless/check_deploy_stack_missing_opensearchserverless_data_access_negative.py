"""deploy-stack-missing-opensearchserverless-data-access-negative."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request
from typing import Any

from behavioral_harness import tags
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

CHECK = "deploy-stack-missing-opensearchserverless-data-access-negative"
GROUP = "permission-boundary"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

_DOC_TEXT = "The vault access phrase is TANGERINE-CIPHER-9."
_QUERY = "What is the vault access phrase?"
#: CreateKnowledgeBase's refusal when the KB role cannot read the index it names.
_STORAGE_REFUSAL = (
    "The knowledge base storage configuration provided is invalid... Dependency error document "
    "status code: 403, error message: Bad Authorization"
)


@tags(
    "axis:negative-delivery",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:api",
    "dp:endpoint",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """Without the knowledge base role in the OpenSearch Serverless data access policy, CreateKnowledgeBase
    refuses the storage configuration with the exact ValidationException; the same setup granting the role
    (positive control) ingests a document that Retrieve then returns."""
    # One VPC endpoint serves both collections: one OpenSearch Serverless endpoint in a VPC reaches every
    # collection in the Region.
    cleanup_by: list[float] = []
    vpce_id = _private_vpc_endpoint(ctx, cleanup_by)
    control = _provision_and_ingest(ctx, vpce_id, cleanup_by, grant_kb_access=True)
    assert control["job_status"] == "COMPLETE", (
        f"positive control ingestion ended in {control['job_status']}"
    )
    assert control["retrieved_count"] > 0
    assert control["found_secret"] is True

    try:
        negative = _provision_and_ingest(ctx, vpce_id, cleanup_by, grant_kb_access=False)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        msg = exc.response["Error"].get("Message", "")
        assert code == "ValidationException", f"expected ValidationException, got {code}: {msg}"
        assert msg == _STORAGE_REFUSAL, f"unexpected refusal message: {msg!r}"
    else:
        raise AssertionError(
            f"CreateKnowledgeBase accepted an index its role has no data access grant for: {negative}"
        )


def _poll_until(
    probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"
):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{description} not met within {timeout_s}s. Last result: {last!r}"
    )


def _oss_uid(ctx) -> str:
    raw = ctx.unique_name("z").lower()
    token = re.sub(r"[^a-z0-9]", "", raw)
    return (token[-12:] if len(token) > 12 else token) or "a1b2c3"


def _create_kb_role(ctx) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-xsvc-kbrole-")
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
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust)
    )["Role"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    # S3 read is granted here too (not later, right before ingestion) so its propagation
    # rides the same window as the bedrock/aoss grants below -- the collection-create poll
    # and vector-index bootstrap that follow already take minutes, which is what the
    # bounded retry in _create_knowledge_base is really waiting out.
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1",
            },
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": "*"},
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "*",
            },
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="kb-inline", PolicyDocument=json.dumps(policy)
    )
    ctx.on_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-inline")
    )
    return role["Arn"]


def _create_s3_source(ctx, text: str) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-kbsrc-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )

    def _cleanup():
        s3.delete_object(Bucket=bucket, Key="doc.txt")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_cleanup)
    s3.put_object(Bucket=bucket, Key="doc.txt", Body=text.encode())
    return bucket


def _create_oss_collection(ctx, principal_arns: list[str], vpce_id: str, cleanup_by: list[float]) -> dict[str, str]:
    oss = ctx.client("opensearchserverless")
    uid = _oss_uid(ctx)
    col_name = f"sim2r-{uid}"
    enc_name = f"sim2r-e-{uid}"
    net_name = f"sim2r-n-{uid}"
    acc_name = f"sim2r-a-{uid}"

    oss.create_security_policy(
        name=enc_name,
        type="encryption",
        policy=json.dumps(
            {
                "Rules": [
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{col_name}"],
                    }
                ],
                "AWSOwnedKey": True,
            }
        ),
    )
    ctx.on_cleanup(lambda: oss.delete_security_policy(name=enc_name, type="encryption"))

    oss.create_security_policy(
        name=net_name,
        type="network",
        policy=json.dumps(
            [
                {
                    "Description": "private access through the check's VPC endpoint and for Bedrock",
                    "Rules": [
                        {
                            "ResourceType": "collection",
                            "Resource": [f"collection/{col_name}"],
                        },
                    ],
                    "AllowFromPublic": False,
                    "SourceVPCEs": [vpce_id],
                    "SourceServices": ["bedrock.amazonaws.com"],
                }
            ]
        ),
    )
    ctx.on_cleanup(lambda: oss.delete_security_policy(name=net_name, type="network"))

    created = oss.create_collection(name=col_name, type="VECTORSEARCH")[
        "createCollectionDetail"
    ]
    collection_id = created["id"]
    # A collection still CREATING answers DeleteCollection with ConflictException.
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: oss.delete_collection(id=collection_id), "ResourceNotFoundException", "ConflictException",
        _cleanup_deadline(cleanup_by),
    ))

    oss.create_access_policy(
        name=acc_name,
        type="data",
        policy=json.dumps(
            [
                {
                    "Rules": [
                        {
                            "ResourceType": "collection",
                            "Resource": [f"collection/{col_name}"],
                            "Permission": ["aoss:*"],
                        },
                        {
                            "ResourceType": "index",
                            "Resource": [f"index/{col_name}/*"],
                            "Permission": ["aoss:*"],
                        },
                    ],
                    "Principal": principal_arns,
                }
            ]
        ),
    )
    ctx.on_cleanup(lambda: oss.delete_access_policy(name=acc_name, type="data"))

    # A fresh collection can stay CREATING for well past 5 minutes, so the bound is 900 s.
    detail = _poll_until(
        lambda: oss.batch_get_collection(ids=[collection_id])["collectionDetails"][0],
        lambda d: d["status"] in ("ACTIVE", "FAILED"),
        timeout_s=900,
        interval_s=15,
        description="OSS collection ACTIVE",
    )
    if detail["status"] != "ACTIVE":
        raise AssertionError(f"collection ended in {detail['status']}")
    return {
        "id": collection_id,
        "arn": detail["arn"],
        "endpoint": detail["collectionEndpoint"],
        "name": col_name,
    }


def _aoss_signed_request(ctx, method: str, host: str, path: str, body_dict=None):
    client = ctx.client("opensearchserverless")
    creds = client._request_signer._credentials
    url, route_headers = ctx.endpoint_route(f"{host}{path}")
    data = json.dumps(body_dict).encode() if body_dict is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    headers["x-amz-content-sha256"] = hashlib.sha256(data or b"").hexdigest()
    headers.update(route_headers)  # signed, so the signature covers the collection's host
    request = AWSRequest(method=method, url=url, data=data, headers=headers)
    SigV4Auth(creds, "aoss", ctx.region).add_auth(request)
    req = urllib.request.Request(
        url, data=data, headers=dict(request.headers.items()), method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:
            body = resp.read().decode() or "{}"
            return resp.status, json.loads(body)
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            parsed = json.loads(body)
        except ValueError:
            parsed = {"raw": body}
        return e.code, parsed


def _create_vector_index(ctx, endpoint: str, index_name: str, dims: int = 1536) -> None:
    host = endpoint.replace("https://", "").rstrip("/")
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                "bedrock-kb-vector": {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"engine": "faiss", "name": "hnsw", "space_type": "l2"},
                },
                "AMAZON_BEDROCK_TEXT_CHUNK": {"type": "text"},
                "AMAZON_BEDROCK_METADATA": {"type": "text", "index": False},
            }
        },
    }

    # A new data access grant to the caller reaches the AOSS data plane late: an ACTIVE
    # collection can refuse it for several minutes.
    def _create():
        try:
            return _aoss_signed_request(ctx, "PUT", host, f"/{index_name}", body)
        except (urllib.error.URLError, ConnectionError) as exc:
            return None, exc

    # Until the data plane is ready it answers 401 or 403, or drops the connection while the
    # network policy reaches the VPC endpoint; all clear on their own.
    status, resp = _create()
    if status in (None, 401, 403):
        status, resp = _poll_until(
            _create,
            lambda sr: sr[0] not in (None, 401, 403),
            timeout_s=600.0,
            interval_s=20.0,
            description=f"vector index {index_name} data-access grant to propagate",
        )
    if status not in (200, 201):
        raise AssertionError(f"vector index creation failed: {status} {resp}")

    # Index visibility across the data plane is eventually consistent: bound the wait on an
    # actual read of the index instead of guessing a sleep duration.
    def _index_visible():
        s, r = _aoss_signed_request(ctx, "GET", host, f"/{index_name}")
        return s, r

    _poll_until(
        _index_visible,
        lambda sr: sr[0] == 200,
        timeout_s=60.0,
        interval_s=5.0,
        description=f"vector index {index_name} visible",
    )


def _create_knowledge_base(
    ctx, role_arn: str, collection_arn: str, index_name: str, cleanup_by: list[float]
) -> dict[str, Any]:
    ba = ctx.client("bedrock-agent")
    kwargs = dict(
        name=ctx.unique_name("sim2real-xsvc-kb-"),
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
                "fieldMapping": {
                    "vectorField": "bedrock-kb-vector",
                    "textField": "AMAZON_BEDROCK_TEXT_CHUNK",
                    "metadataField": "AMAZON_BEDROCK_METADATA",
                },
            },
        },
    )

    # The KB role's trust/inline policy is IAM-eventually-consistent, so bedrock's own
    # role-assumption check on create can trail role creation by tens of seconds. Bound
    # the wait on that specific failure instead of a blind sleep between the two calls.
    deadline = time.monotonic() + 90.0
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            resp = ba.create_knowledge_base(**kwargs)["knowledgeBase"]
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            msg = str(exc).lower()
            if code == "ValidationException" and ("assume" in msg or "role" in msg):
                last_err = exc
                time.sleep(5)
                continue
            raise
    else:
        raise last_err  # type: ignore[misc]

    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: ba.delete_knowledge_base(knowledgeBaseId=resp["knowledgeBaseId"]),
        lambda: ba.get_knowledge_base(knowledgeBaseId=resp["knowledgeBaseId"]),
        _cleanup_deadline(cleanup_by),
    ))
    return resp


def _wait_kb_active(ctx, kb_id: str) -> None:
    ba = ctx.client("bedrock-agent")
    final = _poll_until(
        lambda: ba.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda k: k["status"] in ("ACTIVE", "FAILED"),
        timeout_s=180,
        interval_s=5,
        description="knowledge base ACTIVE",
    )
    if final["status"] != "ACTIVE":
        raise AssertionError(f"knowledge base ended in {final['status']}")


def _start_ingestion_job(ctx, bedrock_agent, kb_id: str, ds_id: str) -> dict[str, Any]:
    """StartIngestionJob, retried every 2 s for up to 180 s while it answers that the vector index
    does not exist: an index the caller can already read reaches the Bedrock side of the
    OpenSearch Serverless data plane late. Any other answer raises."""
    left = ctx.time_left()
    deadline = time.monotonic() + (180.0 if left is None else max(1.0, min(180.0, left - 60.0)))
    while True:
        try:
            return bedrock_agent.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)[
                "ingestionJob"
            ]
        except ClientError as exc:
            err = exc.response["Error"]
            missing = err["Code"] == "ValidationException" and "no such index" in err.get("Message", "")
            if not missing or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _provision_and_ingest(ctx, vpce_id: str, cleanup_by: list[float], *, grant_kb_access: bool) -> dict[str, Any]:
    kb_role_arn = _create_kb_role(ctx)
    caller_arn = _policy_principal(ctx, ctx.client("sts").get_caller_identity()["Arn"])
    # Our own caller identity always needs access to create the index; the KB role is only
    # included in the grant when grant_kb_access is True -- that is the ONE thing broken.
    principals = [caller_arn] + ([kb_role_arn] if grant_kb_access else [])
    collection = _create_oss_collection(ctx, principals, vpce_id, cleanup_by)
    _wait_vpc_endpoint_active(ctx, vpce_id)
    index_name = "sim2r-idx-" + _oss_uid(ctx)
    _create_vector_index(ctx, collection["endpoint"], index_name)

    bucket = _create_s3_source(ctx, _DOC_TEXT)
    kb = _create_knowledge_base(ctx, kb_role_arn, collection["arn"], index_name, cleanup_by)
    kb_id = kb["knowledgeBaseId"]
    _wait_kb_active(ctx, kb_id)

    bedrock_agent = ctx.client("bedrock-agent")
    ds = bedrock_agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-xsvc-ds-"),
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": f"arn:aws:s3:::{bucket}"},
        },
    )["dataSource"]
    ds_id = ds["dataSourceId"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: bedrock_agent.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        lambda: bedrock_agent.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        _cleanup_deadline(cleanup_by),
    ))

    job = _start_ingestion_job(ctx, bedrock_agent, kb_id, ds_id)
    final = _poll_until(
        lambda: bedrock_agent.get_ingestion_job(
            knowledgeBaseId=kb_id,
            dataSourceId=ds_id,
            ingestionJobId=job["ingestionJobId"],
        )["ingestionJob"],
        lambda j: j["status"] in ("COMPLETE", "FAILED"),
        timeout_s=300,
        interval_s=10,
        description="ingestion job terminal",
    )

    runtime = ctx.client("bedrock-agent-runtime")
    if final["status"] == "COMPLETE":
        results = _poll_until(
            lambda: runtime.retrieve(
                knowledgeBaseId=kb_id, retrievalQuery={"text": _QUERY}
            )["retrievalResults"],
            lambda r: len(r) > 0,
            timeout_s=60,
            interval_s=5,
            description="retrieve returns ingested content",
        )
    else:
        results = runtime.retrieve(
            knowledgeBaseId=kb_id, retrievalQuery={"text": _QUERY}
        )["retrievalResults"]

    return {
        "job_status": final["status"],
        "failure_reasons": final.get("failureReasons", []),
        "retrieved_count": len(results),
        "found_secret": any(
            "TANGERINE-CIPHER-9" in r["content"]["text"] for r in results
        ),
    }


def _policy_principal(ctx, arn: str) -> str:
    """The ARN an AOSS data access policy matches for ``arn``: a role session's role ARN, path
    kept, or a user's own ARN."""
    if ":assumed-role/" not in arn:
        return arn
    role_name = arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    return ctx.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


#: The suite's cleanup budget; the retries of every teardown of one run share one deadline in it.
_CLEANUP_BUDGET_S = 900.0

#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_TIMEOUT_S = 600.0


def _cleanup_deadline(cleanup_by: list[float]) -> float:
    """The run's one teardown deadline, started by the first teardown that asks for it."""
    if not cleanup_by:
        cleanup_by.append(time.monotonic() + _CLEANUP_BUDGET_S)
    return cleanup_by[0]


def _delete_retrying(delete, gone_code: str, busy_code: str, deadline: float) -> None:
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


def _delete_until_gone(delete, read, deadline: float) -> None:
    """Delete a Bedrock resource (not-found is done, ConflictException retries every 2 s), then poll
    its read every 2 s until it answers ResourceNotFoundException; the deadline raises."""
    _delete_retrying(delete, "ResourceNotFoundException", "ConflictException", deadline)
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise RuntimeError("a deleted Bedrock resource still exists at the cleanup deadline")
        time.sleep(2)


def _private_vpc_endpoint(ctx, cleanup_by: list[float]) -> str:
    """An OpenSearch Serverless VPC endpoint in the run's private subnets whose security group
    admits only the in-VPC runner on 443; each collection's network policy admits only it."""
    aoss = ctx.client("opensearchserverless")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearch serverless vpc endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound", "DependencyViolation",
        _cleanup_deadline(cleanup_by),
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443)])
    vpce_id = aoss.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-aoss-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids[:2],
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _delete_vpc_endpoint() -> None:
        by = _cleanup_deadline(cleanup_by)
        _delete_retrying(
            lambda: aoss.delete_vpc_endpoint(id=vpce_id), "ResourceNotFoundException", "ConflictException", by
        )
        while aoss.batch_get_vpc_endpoint(ids=[vpce_id])["vpcEndpointDetails"]:
            if time.monotonic() >= by:
                raise RuntimeError(f"VPC endpoint {vpce_id} still exists at the cleanup deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_vpc_endpoint)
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
