"""deploy-opensearchserverless-collection-data-access-policy-positive."""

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
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

CHECK = "deploy-opensearchserverless-collection-data-access-policy-positive"
GROUP = "permission-boundary"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]

_DOC_TEXT = "The mission control override password is BLUEBERRY-97."
_QUERY = "What is the mission control override password?"


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "concern:representation",
    "dp:api",
    "dp:endpoint",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """The deployed OpenSearch Serverless data access policy grants the knowledge base role
    aoss:APIAccessAll on the collection: an ingestion job succeeds and a retrieval returns the
    ingested content."""
    caller_arn = _caller_principal_arn(ctx)
    kb_role_arn, role_name = _create_kb_role(ctx, caller_arn)
    collection = _create_oss_collection(
        ctx, principal_arns=[kb_role_arn, caller_arn], acc_name_out=[]
    )
    index_name = "sim2r-idx-" + _oss_uid(ctx)

    # The exact data access policy statement enforcement depends on.
    oss = ctx.client("opensearchserverless")
    policy_detail = oss.get_access_policy(
        name=collection["access_policy_name"], type="data"
    )["accessPolicyDetail"]
    # opensearchserverless's Policy shape is a Smithy Document -- botocore already
    # deserializes it into a native list/dict; re-parsing it as a JSON string raised
    # TypeError against real AWS.
    rules = policy_detail["policy"][0]
    assert kb_role_arn in rules["Principal"]
    perms = {p for rule in rules["Rules"] for p in rule["Permission"]}
    assert "aoss:*" in perms or "aoss:APIAccessAll" in perms

    # A data access policy alone never authorizes a data-plane call (AWS: "Being granted
    # permissions within a data access policy is not sufficient... An associated principal
    # must ALSO be granted the IAM permission aoss:APIAccessAll"). The KB role carries that
    # IAM grant; the bare caller identity does not. Sign the vector-index PUT as the role.
    kb_creds = _assume_role_credentials(ctx, kb_role_arn)
    _create_vector_index(ctx, collection["endpoint"], index_name, creds=kb_creds)

    bucket = _create_s3_source(ctx, _DOC_TEXT)
    kb = _create_knowledge_base(ctx, kb_role_arn, collection["arn"], index_name)
    kb_id = kb["knowledgeBaseId"]
    _wait_kb_active(ctx, kb_id)

    _grant_kb_role_s3_access(ctx, role_name, bucket)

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
    ctx.on_cleanup(
        lambda: bedrock_agent.delete_data_source(
            knowledgeBaseId=kb_id, dataSourceId=ds_id
        )
    )

    final = _run_ingestion_job(ctx, bedrock_agent, kb_id, ds_id)
    assert final["status"] == "COMPLETE", (
        f"ingestion job ended in {final['status']}: {final.get('failureReasons')}"
    )
    assert final["statistics"]["numberOfDocumentsScanned"] >= 1
    assert final["statistics"]["numberOfNewDocumentsIndexed"] >= 1

    runtime = ctx.client("bedrock-agent-runtime")
    results = _poll_until(
        lambda: runtime.retrieve(
            knowledgeBaseId=kb_id, retrievalQuery={"text": _QUERY}
        )["retrievalResults"],
        lambda r: len(r) > 0,
        timeout_s=60,
        interval_s=5,
        description="retrieve returns ingested content",
    )
    assert any("BLUEBERRY-97" in r["content"]["text"] for r in results)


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


def _run_ingestion_job(ctx, bedrock_agent, kb_id: str, ds_id: str) -> dict[str, Any]:
    final: dict[str, Any] = {}
    deadline = time.monotonic() + min(120.0, ctx.time_left())
    while True:
        job = bedrock_agent.start_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id
        )["ingestionJob"]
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
        if final["status"] == "COMPLETE" or time.monotonic() >= deadline:
            return final
        # A freshly granted S3 read permission can still lag IAM propagation by tens
        # of seconds; retry the job itself rather than trusting a single attempt.
        time.sleep(2)


def _caller_principal_arn(ctx) -> str:
    # OpenSearch Serverless data access policies match IAM role/user ARNs, not AWS STS
    # session ARNs -- an assumed-role caller must be reduced to its underlying role ARN
    # or the signed data-plane request the check itself issues gets a 403.
    arn = ctx.client("sts").get_caller_identity()["Arn"]
    if ":assumed-role/" in arn:
        parts = arn.split(":")
        account = parts[4]
        role_name = parts[5].split("/")[1]
        return f"arn:aws:iam::{account}:role/{role_name}"
    return arn


def _oss_uid(ctx) -> str:
    raw = ctx.unique_name("z").lower()
    token = re.sub(r"[^a-z0-9]", "", raw)
    return (token[-12:] if len(token) > 12 else token) or "a1b2c3"


def _create_kb_role(ctx, caller_arn: str) -> tuple[str, str]:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-xsvc-kbrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
            },
            # Lets the check itself assume this role to sign the vector-index PUT with the
            # role's own aoss:APIAccessAll grant -- see the comment at the call site.
            {
                "Effect": "Allow",
                "Principal": {"AWS": caller_arn},
                "Action": "sts:AssumeRole",
            },
        ],
    }
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "bedrock:InvokeModel",
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1",
            },
            {"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": "*"},
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="kb-inline", PolicyDocument=json.dumps(policy)
    )
    ctx.on_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-inline")
    )
    return role["Arn"], role_name


def _grant_kb_role_s3_access(ctx, role_name: str, bucket: str) -> None:
    iam = ctx.client("iam")
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="kb-s3", PolicyDocument=json.dumps(policy)
    )
    ctx.on_cleanup(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-s3")
    )


def _create_s3_source(ctx, text: str) -> str:
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-kbsrc-")
    # us-east-1 rejects an explicit LocationConstraint on CreateBucket; every other region requires one.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    def _cleanup():
        s3.delete_object(Bucket=bucket, Key="doc.txt")
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_cleanup)
    s3.put_object(Bucket=bucket, Key="doc.txt", Body=text.encode())
    return bucket


def _create_oss_collection(
    ctx, principal_arns: list[str], acc_name_out: list
) -> dict[str, str]:
    oss = ctx.client("opensearchserverless")
    uid = _oss_uid(ctx)
    col_name = f"sim2r-{uid}"
    enc_name = f"sim2r-e-{uid}"
    net_name = f"sim2r-n-{uid}"
    acc_name = f"sim2r-a-{uid}"
    vpce_id = _create_private_vpc_endpoint(ctx)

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

    created = oss.create_collection(
        name=col_name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": CHECK}]
    )["createCollectionDetail"]
    collection_id = created["id"]
    ctx.on_cleanup(lambda: oss.delete_collection(id=collection_id))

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
    acc_name_out.append(acc_name)

    detail = _poll_until(
        lambda: oss.batch_get_collection(ids=[collection_id])["collectionDetails"][0],
        lambda d: d["status"] in ("ACTIVE", "FAILED"),
        # Measured against real AWS: a VECTORSEARCH collection sometimes needs longer than
        # 300s to leave CREATING, so 300s alone intermittently reads as a hang, not a defect.
        timeout_s=480,
        interval_s=10,
        description="OSS collection ACTIVE",
    )
    if detail["status"] != "ACTIVE":
        raise AssertionError(f"collection ended in {detail['status']}")
    _wait_vpc_endpoint_active(ctx, vpce_id)
    return {
        "id": collection_id,
        "arn": detail["arn"],
        "endpoint": detail["collectionEndpoint"],
        "name": col_name,
        "access_policy_name": acc_name,
    }


def _aoss_signed_request(
    ctx, method: str, host: str, path: str, body_dict=None, *, creds=None
):
    if creds is None:
        creds = ctx.client("opensearchserverless")._request_signer._credentials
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


def _create_vector_index(
    ctx, endpoint: str, index_name: str, dims: int = 1536, *, creds=None
) -> None:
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
    # AWS's own console docs warn data access policy enforcement can lag up to ~5 minutes
    # ("if it takes more than 5 minutes, contact Support") after the control plane reports
    # the collection ACTIVE; retry the real call for that long rather than guessing a wait.
    last_status, last_resp = None, None
    deadline = time.monotonic() + min(480, ctx.time_left())
    while True:
        status, resp = _aoss_signed_request(
            ctx, "PUT", host, f"/{index_name}", body, creds=creds
        )
        if status in (200, 201):
            return
        last_status, last_resp = status, resp
        if status != 403 or time.monotonic() >= deadline:
            break
        time.sleep(2)
    raise AssertionError(f"vector index creation failed: {last_status} {last_resp}")


def _assume_role_credentials(ctx, role_arn: str) -> Credentials:
    sts = ctx.client("sts")

    def _attempt() -> Credentials:
        resp = sts.assume_role(
            RoleArn=role_arn, RoleSessionName=ctx.unique_name("sim2r-sess-")
        )["Credentials"]
        return Credentials(
            resp["AccessKeyId"], resp["SecretAccessKey"], resp["SessionToken"]
        )

    # The trust policy was just widened to add this caller as a principal; AssumeRole can
    # reject for a few seconds until that propagates, so retry the real call.
    return _retry_on_client_error(
        _attempt,
        timeout_s=60,
        interval_s=5,
        description="assume KB role (trust policy propagation)",
    )


def _retry_on_client_error(
    fn, *, timeout_s: float, interval_s: float, description: str
):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"{description} did not converge within {timeout_s}s: {exc}"
                ) from exc
            time.sleep(interval_s)


def _create_knowledge_base(
    ctx, role_arn: str, collection_arn: str, index_name: str
) -> dict[str, Any]:
    ba = ctx.client("bedrock-agent")

    def _attempt():
        return ba.create_knowledge_base(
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
            tags={"sim2real": CHECK},
        )["knowledgeBase"]

    # CreateKnowledgeBase validates the IAM role trust and the OSS index synchronously;
    # a role or index created moments ago can still be propagating through their
    # respective control planes, so retry the real call rather than guessing a fixed wait.
    resp = _retry_on_client_error(
        _attempt,
        timeout_s=90,
        interval_s=10,
        description="knowledge base role/index propagation",
    )
    ctx.on_cleanup(
        lambda: ba.delete_knowledge_base(knowledgeBaseId=resp["knowledgeBaseId"])
    )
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


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    import ssl

    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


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
