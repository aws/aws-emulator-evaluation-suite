"""lambda-bedrock-agent-retrieve-and-generate-positive."""

from __future__ import annotations

import hashlib
import io
import json
import time
import zipfile
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-bedrock-agent-retrieve-and-generate-positive"
GROUP = "sdk-call"
SERVICES = ["bedrock-agent", "lambda", "opensearchserverless"]


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "dp:endpoint",
    "net:private",
    "plane:data",
    "resource:account-singleton:aoss-vpc-endpoint",
)
def run(ctx) -> None:
    """A Lambda whose role has bedrock:RetrieveAndGenerate + bedrock:InvokeModel calls
    RetrieveAndGenerate against a real ingested knowledge base and gets back a generated
    answer that cites the knowledge base as its source."""
    kb_id = _build_ready_knowledge_base(
        ctx,
        "Project codename Sapphire Otter is the internal name for the fidelity test "
        "suite's retrieval-augmented-generation regression harness.",
    )

    lambda_role_arn, _ = _create_role(
        ctx,
        _LAMBDA_TRUST,
        [
            {
                "Effect": "Allow",
                "Action": ["bedrock:RetrieveAndGenerate", "bedrock:Retrieve"],
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": ["bedrock:InvokeModel", "bedrock:GetInferenceProfile"],
                "Resource": "*",
            },
        ],
        "sim2real-lambdarole-",
        managed_policy_arn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    )
    fn_name = _create_lambda(ctx, lambda_role_arn, _RETRIEVE_AND_GENERATE_HANDLER)

    # Ingested vectors become searchable only after the collection's next index refresh, so a
    # call straight after the job completes can still retrieve nothing to cite.
    deadline = time.monotonic() + 180
    while True:
        body = _invoke(
            ctx,
            fn_name,
            {
                "region": ctx.region,
                "kb_id": kb_id,
                "query": "What is the internal codename for the fidelity test suite's RAG regression harness?",
                # Titan Text Express is not invocable; Nova Lite is reached through its
                # cross-region inference profile.
                "model_arn": f"arn:aws:bedrock:{ctx.region}:{ctx.account}:inference-profile/{_GEN_PROFILE}",
            },
        )
        if body.get("ok") is not True or body["citation_count"] or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert body["ok"] is True, body
    assert isinstance(body["answer"], str) and len(body["answer"]) > 0, body
    assert body["citation_count"] >= 1, body
    assert "sapphire otter" in body["answer"].lower(), (
        f"generated answer is not grounded in the ingested document: {body['answer']!r}"
    )
    assert any("sapphire otter" in ref.lower() for ref in body["refs"]), (
        f"no retrieved citation reference actually contains the ingested fact: {body['refs']!r}"
    )


_GEN_PROFILE = "us.amazon.nova-lite-v1:0"

_RETRIEVE_AND_GENERATE_HANDLER = """
import boto3

def handler(event, context):
    client = boto3.client("bedrock-agent-runtime", region_name=event["region"])
    try:
        resp = client.retrieve_and_generate(
            input={"text": event["query"]},
            retrieveAndGenerateConfiguration={
                "type": "KNOWLEDGE_BASE",
                "knowledgeBaseConfiguration": {
                    "knowledgeBaseId": event["kb_id"],
                    "modelArn": event["model_arn"],
                },
            },
        )
        citations = resp.get("citations", [])
        refs = []
        for c in citations:
            for r in c.get("retrievedReferences", []):
                refs.append(r.get("content", {}).get("text", ""))
        return {
            "ok": True,
            "answer": resp["output"]["text"],
            "citation_count": len(citations),
            "refs": refs,
        }
    except Exception as e:  # noqa: BLE001
        code = getattr(e, "response", {}).get("Error", {}).get("Code", type(e).__name__)
        return {"ok": False, "code": code}
"""


_LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _bedrock_trust(caller_arn: str) -> str:
    # Trusts bedrock.amazonaws.com (so the KB service can assume it) AND the check's own caller
    # (so the check itself can assume it to sign the AOSS index-creation call as this role — see
    # _sigv4_request).
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "bedrock.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                },
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": caller_arn},
                    "Action": "sts:AssumeRole",
                },
            ],
        }
    )


def _create_role(
    ctx, trust_policy_json, inline_statements, name_prefix, managed_policy_arn=None
):
    iam = ctx.client("iam")
    role_name = ctx.unique_name(name_prefix)
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=trust_policy_json,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]

    def _cleanup():
        if managed_policy_arn:
            try:
                iam.detach_role_policy(RoleName=role_name, PolicyArn=managed_policy_arn)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="inline")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup)
    if managed_policy_arn:
        iam.attach_role_policy(RoleName=role_name, PolicyArn=managed_policy_arn)
    if inline_statements:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName="inline",
            PolicyDocument=json.dumps(
                {"Version": "2012-10-17", "Statement": inline_statements}
            ),
        )
    return role["Arn"], role_name


def _zip_code(src: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", src)
    return buf.getvalue()


def _create_lambda(ctx, role_arn, src, env=None, timeout=120):
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-lambda-fn-")
    zip_bytes = _zip_code(src)
    deadline = time.monotonic() + 90
    last_err: Any = None
    created = False
    while time.monotonic() < deadline:
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": zip_bytes},
                Timeout=timeout,
                Environment={"Variables": env or {}},
                Tags={"sim2real": "true"},
            )
            created = True
            break
        except lam.exceptions.InvalidParameterValueException as err:
            last_err = err
            time.sleep(5)
    if not created:
        raise AssertionError(f"lambda role never became assumable: {last_err}")
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return fn_name


def _invoke(ctx, fn_name, payload):
    lam = ctx.client("lambda")
    resp = lam.invoke(FunctionName=fn_name, Payload=json.dumps(payload).encode())
    raw = resp["Payload"].read()
    if resp.get("FunctionError"):
        raise AssertionError(f"lambda invocation errored: {raw!r}")
    return json.loads(raw)


def _caller_principal_arn(ctx) -> str:
    arn = ctx.client("sts").get_caller_identity()["Arn"]
    if ":assumed-role/" in arn:
        parts = arn.split(":")
        account = parts[4]
        role_name = parts[5].split("/")[1]
        return f"arn:aws:iam::{account}:role/{role_name}"
    return arn


def _sigv4_request(ctx, sts_creds, region, method, url, body=None):
    """Sign a raw HTTP request against the AOSS data plane with *sts_creds*
    (an ``AssumeRole`` ``Credentials`` dict) — never the caller's own leased identity. AOSS's data
    plane authorizes on the resource-based access policy's Principal AND requires that same
    principal to hold an identity-based ``aoss:APIAccessAll`` grant; only a role we attach that
    policy to (here, the KB execution role) satisfies both, so index creation must be signed as
    that role, not as whichever identity happens to be running the check."""
    import requests
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    creds = Credentials(
        access_key=sts_creds["AccessKeyId"],
        secret_key=sts_creds["SecretAccessKey"],
        token=sts_creds.get("SessionToken"),
    )
    url, route_headers = ctx.endpoint_route(url)
    request = AWSRequest(
        method=method, url=url, data=body,
        headers={
            "Content-Type": "application/json",
            "x-amz-content-sha256": hashlib.sha256(body or b"").hexdigest(),
            **route_headers,
        },
    )
    SigV4Auth(creds, "aoss", region).add_auth(request)
    resp = requests.request(
        method, url, data=body, headers=dict(request.headers.items()), timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, (resp.json() if resp.content else {})


def _build_ready_knowledge_base(ctx, ingest_text: str) -> str:
    import requests

    oss = ctx.client("opensearchserverless")
    s3 = ctx.client("s3")
    bedrock_agent = ctx.client("bedrock-agent")
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-kb-")

    kb_role_name = ctx.unique_name("sim2real-kbrole-")
    caller_arn = _caller_principal_arn(ctx)
    # The data access policy below names the KB role's returned ARN, so the role exists first.
    kb_role_arn = iam.create_role(
        RoleName=kb_role_name,
        AssumeRolePolicyDocument=_bedrock_trust(caller_arn),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]

    def _cleanup_kb_role():
        try:
            iam.delete_role_policy(RoleName=kb_role_name, PolicyName="inline")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=kb_role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_kb_role)

    enc_policy = json.dumps(
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{name}"]}
            ],
            "AWSOwnedKey": True,
        }
    )
    oss.create_security_policy(name=name, type="encryption", policy=enc_policy)
    ctx.on_cleanup(lambda: oss.delete_security_policy(name=name, type="encryption"))

    vpce_id = _create_private_vpc_endpoint(ctx)
    net_policy = json.dumps(
        [
            {
                "Rules": [
                    {"ResourceType": "collection", "Resource": [f"collection/{name}"]},
                ],
                "AllowFromPublic": False,
                "SourceVPCEs": [vpce_id],
                "SourceServices": ["bedrock.amazonaws.com"],
            }
        ]
    )
    oss.create_security_policy(name=name, type="network", policy=net_policy)
    ctx.on_cleanup(lambda: oss.delete_security_policy(name=name, type="network"))

    access_policy = json.dumps(
        [
            {
                "Rules": [
                    {
                        "ResourceType": "index",
                        "Resource": [f"index/{name}/*"],
                        "Permission": [
                            "aoss:CreateIndex",
                            "aoss:DeleteIndex",
                            "aoss:UpdateIndex",
                            "aoss:DescribeIndex",
                            "aoss:ReadDocument",
                            "aoss:WriteDocument",
                        ],
                    },
                    {
                        "ResourceType": "collection",
                        "Resource": [f"collection/{name}"],
                        "Permission": [
                            "aoss:CreateCollectionItems",
                            "aoss:DescribeCollectionItems",
                            "aoss:UpdateCollectionItems",
                        ],
                    },
                ],
                "Principal": [caller_arn, kb_role_arn],
            }
        ]
    )
    oss.create_access_policy(name=name, type="data", policy=access_policy)
    ctx.on_cleanup(lambda: oss.delete_access_policy(name=name, type="data"))

    resp = oss.create_collection(
        name=name, type="VECTORSEARCH", tags=[{"key": "sim2real", "value": "true"}]
    )
    collection_id = resp["createCollectionDetail"]["id"]
    ctx.on_cleanup(lambda: oss.delete_collection(id=collection_id))

    # 600s, not 300s: measured OpenSearch Serverless collection creation latency in this same
    # directory's sibling checks (e.g. _wait_collection_active's timeout_s=600.0) sometimes
    # exceeds 300s, and a tight deadline here reads a correct-but-slower target as broken.
    deadline = time.monotonic() + 600
    details = None
    while time.monotonic() < deadline:
        details = oss.batch_get_collection(ids=[collection_id])["collectionDetails"][0]
        if details["status"] == "ACTIVE":
            break
        if details["status"] == "FAILED":
            raise AssertionError("OpenSearch Serverless collection failed to create")
        time.sleep(2)
    if not details or details["status"] != "ACTIVE":
        raise AssertionError("OpenSearch Serverless collection never became ACTIVE")
    _wait_vpc_endpoint_active(ctx, vpce_id)
    collection_arn = details["arn"]
    endpoint = details["collectionEndpoint"]

    bucket_name = ctx.unique_name("sim2real-kb-docs-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket_name)
    else:
        s3.create_bucket(
            Bucket=bucket_name,
            CreateBucketConfiguration={"LocationConstraint": ctx.region},
        )
    s3.put_bucket_tagging(
        Bucket=bucket_name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]}
    )

    def _cleanup_bucket():
        try:
            s3.delete_object(Bucket=bucket_name, Key="doc.txt")
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
                raise
        s3.delete_bucket(Bucket=bucket_name)

    ctx.on_cleanup(_cleanup_bucket)
    s3.put_object(Bucket=bucket_name, Key="doc.txt", Body=ingest_text.encode())
    bucket_arn = f"arn:aws:s3:::{bucket_name}"

    iam.put_role_policy(
        RoleName=kb_role_name,
        PolicyName="inline",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "bedrock:InvokeModel",
                        "Resource": [
                            f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1",
                            f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-text-express-v1",
                        ],
                    },
                    {
                        "Effect": "Allow",
                        "Action": "aoss:APIAccessAll",
                        "Resource": collection_arn,
                    },
                    {
                        "Effect": "Allow",
                        "Action": ["s3:GetObject", "s3:ListBucket"],
                        "Resource": [bucket_arn, f"{bucket_arn}/*"],
                    },
                ],
            }
        ),
    )

    # Create the vector index signed as the KB role, not the bare test-harness identity: AOSS's
    # data plane authorizes on the resource-based access policy's Principal AND requires that same
    # principal to also hold the identity-based aoss:APIAccessAll grant just attached above, so
    # signing as the caller (who has the former but not the latter) is refused with a bare 403.
    index_name = "sim2real-vectors"
    index_body = json.dumps(
        {
            "settings": {"index.knn": True},
            "mappings": {
                "properties": {
                    "vector": {
                        "type": "knn_vector",
                        "dimension": 1536,
                        "method": {
                            "engine": "faiss",
                            "name": "hnsw",
                            "space_type": "l2",
                        },
                    },
                    "text": {"type": "text"},
                    "metadata": {"type": "text"},
                }
            },
        }
    ).encode()
    sts = ctx.client("sts")
    deadline = time.monotonic() + 180
    created = False
    last = None
    assumed = None
    while time.monotonic() < deadline:
        try:
            assumed = sts.assume_role(
                RoleArn=kb_role_arn, RoleSessionName=ctx.unique_name("sim2real-idx-")
            )["Credentials"]
            status, resp_body = _sigv4_request(
                ctx, assumed, ctx.region, "PUT", f"{endpoint}/{index_name}", body=index_body
            )
        except ClientError as err:
            last = ("assume_role", str(err))
            time.sleep(2)
            continue
        except (ConnectionResetError, requests.exceptions.ConnectionError) as err:
            # The endpoint drops the connection until the network policy reaches its VPC endpoint.
            last = ("dropped", type(err).__name__)
            time.sleep(2)
            continue
        if status in (200, 201):
            created = True
            break
        last = (status, resp_body)
        time.sleep(2)
    if not created:
        assumed_sts = ctx.client(
            "sts",
            creds={
                "aws_access_key_id": assumed["AccessKeyId"],
                "aws_secret_access_key": assumed["SecretAccessKey"],
                "aws_session_token": assumed["SessionToken"],
            },
        )
        assumed_identity = assumed_sts.get_caller_identity()
        raise AssertionError(
            f"kb_role_arn={kb_role_arn} collection_arn={collection_arn} endpoint={endpoint}; "
            f"failed to create OpenSearch Serverless vector index -- "
            f"assumed_identity={assumed_identity.get('Arn')} last={last}"
        )

    kb_deadline = time.monotonic() + 120
    kb_id = None
    last_err: Any = None
    while time.monotonic() < kb_deadline:
        try:
            kb_resp = bedrock_agent.create_knowledge_base(
                name=name,
                roleArn=kb_role_arn,
                tags={"sim2real": "true"},
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/amazon.titan-embed-text-v1",
                    },
                },
                storageConfiguration={
                    "type": "OPENSEARCH_SERVERLESS",
                    "opensearchServerlessConfiguration": {
                        "collectionArn": collection_arn,
                        "fieldMapping": {
                            "metadataField": "metadata",
                            "textField": "text",
                            "vectorField": "vector",
                        },
                        "vectorIndexName": index_name,
                    },
                },
            )
            kb_id = kb_resp["knowledgeBase"]["knowledgeBaseId"]
            break
        except ClientError as err:
            last_err = err
            time.sleep(5)
    if not kb_id:
        raise AssertionError(f"CreateKnowledgeBase never succeeded: {last_err}")
    ctx.on_cleanup(lambda: bedrock_agent.delete_knowledge_base(knowledgeBaseId=kb_id))

    deadline = time.monotonic() + 180
    kb_status = None
    while time.monotonic() < deadline:
        kb_status = bedrock_agent.get_knowledge_base(knowledgeBaseId=kb_id)[
            "knowledgeBase"
        ]["status"]
        if kb_status == "ACTIVE":
            break
        time.sleep(5)
    if kb_status != "ACTIVE":
        raise AssertionError(
            f"knowledge base never became ACTIVE, last status={kb_status}"
        )

    ds_resp = bedrock_agent.create_data_source(
        knowledgeBaseId=kb_id,
        name=f"{name}-ds",
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": bucket_arn},
        },
    )
    ds_id = ds_resp["dataSource"]["dataSourceId"]
    ctx.on_cleanup(
        lambda: bedrock_agent.delete_data_source(
            knowledgeBaseId=kb_id, dataSourceId=ds_id
        )
    )

    # A freshly created AOSS index can answer "no such index" for a while after its PUT
    # succeeds, so starting ingestion retries that one refusal.
    start_deadline = time.monotonic() + 180
    while True:
        try:
            job_resp = bedrock_agent.start_ingestion_job(
                knowledgeBaseId=kb_id, dataSourceId=ds_id
            )
            break
        except ClientError as err:
            if "no such index" not in str(err) or time.monotonic() > start_deadline:
                raise
            time.sleep(2)
    job_id = job_resp["ingestionJob"]["ingestionJobId"]
    deadline = time.monotonic() + 600
    job_status = None
    while time.monotonic() < deadline:
        job_status = bedrock_agent.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"]["status"]
        if job_status == "COMPLETE":
            break
        if job_status == "FAILED":
            raise AssertionError("ingestion job failed")
        time.sleep(2)
    if job_status != "COMPLETE":
        raise AssertionError(f"ingestion job never completed, last status={job_status}")

    return kb_id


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
