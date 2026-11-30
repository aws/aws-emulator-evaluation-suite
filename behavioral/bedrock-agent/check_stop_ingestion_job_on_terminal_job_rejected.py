"""stop-ingestion-job-on-terminal-job-rejected."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "stop-ingestion-job-on-terminal-job-rejected"
GROUP = "visibility-timeout-ttl"
SERVICES = ["bedrock-agent"]

_EMBEDDING_MODEL_ID = "amazon.titan-embed-text-v2:0"
_VECTOR_DIMENSION = 1024

#: OpenSearch Serverless collection creation typically takes several minutes; BatchGetCollection
#: reports CREATING until ACTIVE, and the bound covers the slowest creations seen on real AWS.
_COLLECTION_ACTIVE_TIMEOUT_S = 900.0
#: A new data access or network policy takes up to a few minutes to be enforced, so a data-plane
#: 403 (data access) or 401 (network) inside this window is propagation, and after it a denial.
_ACCESS_POLICY_PROPAGATION_S = 300.0
#: A new collection's endpoint name can take minutes to resolve after the collection is ACTIVE.
_ENDPOINT_RESOLVE_TIMEOUT_S = 300.0
#: An acknowledged index create becomes visible to HEAD /<index> after a short lag.
_INDEX_VISIBLE_TIMEOUT_S = 120.0


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """StopIngestionJob on a COMPLETE job is rejected with ValidationException naming the terminal state
    and leaves the status COMPLETE, while stopping an in-progress job on the same data source
    succeeds (positive control)."""
    role_arn = _create_kb_role(ctx)
    collection_arn, index_name = _create_oss_backed_index(ctx, role_arn)
    kb_id = _create_knowledge_base(ctx, role_arn, collection_arn, index_name)
    ds_id, _bucket = _create_s3_data_source(ctx, kb_id, num_docs=2)

    bedrock = ctx.client("bedrock-agent")

    # Drive a job all the way to COMPLETE.
    job_id = _start_ingestion_job(bedrock, kb_id, ds_id)
    completed = _wait_for_ingestion_job_status(ctx, kb_id, ds_id, job_id, {"COMPLETE", "FAILED"}, timeout_s=600.0)
    assert completed["status"] == "COMPLETE", f"job ended in {completed['status']}"

    # Breaking exactly one thing: stopping a job that is already terminal.
    code, message = _error(
        lambda: bedrock.stop_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id)
    )
    assert code == "ValidationException", f"expected ValidationException, got {code}: {message}"
    assert message == "Ingestion job is already in a terminal state: COMPLETE.", message

    # Effect absent: the terminal job's status did not change.
    unchanged = bedrock.get_ingestion_job(
        knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
    )["ingestionJob"]
    assert unchanged["status"] == "COMPLETE", f"terminal job status mutated to {unchanged['status']}"

    # Positive control: a genuinely in-progress job on the same data source can be stopped.
    control_ds_id, _control_bucket = _create_s3_data_source(ctx, kb_id, num_docs=40)
    control_job_id = _start_ingestion_job(bedrock, kb_id, control_ds_id)
    bedrock.stop_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=control_ds_id, ingestionJobId=control_job_id)
    stopped = _wait_for_ingestion_job_status(
        ctx, kb_id, control_ds_id, control_job_id, {"STOPPED", "COMPLETE", "FAILED"}, timeout_s=120.0
    )
    assert stopped["status"] == "STOPPED", (
        f"control job reached {stopped['status']} instead of STOPPED -- it likely completed too fast to stop"
    )


def _error(fn):
    """Return (Error.Code, Error.Message) of the ClientError fn raises; an unexpected success
    raises, so a target that accepts what AWS refuses fails loudly rather than as a code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a ClientError, but the call succeeded and returned {result!r}")


# Setup-only: the vector store's data-access policy can lag the knowledge base reaching ACTIVE,
# and the first ingestion start is refused with this message until it propagates.
_STORAGE_NOT_READY = "The knowledge base storage configuration provided is invalid, please check your configuration."


def _start_ingestion_job(bedrock, kb_id: str, ds_id: str, timeout_s: float = 180.0) -> str:
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            resp = bedrock.start_ingestion_job(knowledgeBaseId=kb_id, dataSourceId=ds_id)
            return resp["ingestionJob"]["ingestionJobId"]
        except ClientError as exc:
            if exc.response["Error"].get("Message") != _STORAGE_NOT_READY or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _poll_until(probe, predicate, timeout_s, interval_s):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s (last={last!r})")


def _create_kb_role(ctx) -> str:
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    account_id = sts.get_caller_identity()["Account"]
    role_name = ctx.unique_name("sim2real-bedrock-kb-role-")
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "bedrock.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": account_id}},
            }
        ],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust_policy))
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=role_name)))

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["bedrock:InvokeModel"],
                "Resource": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDING_MODEL_ID}",
            },
            {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"], "Resource": "*"},
        ],
    }
    policy_name = "sim2real-kb-policy"
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)))
    return role_arn


def _create_oss_backed_index(ctx, role_arn: str):
    aoss = ctx.client("opensearchserverless")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-kb-").lower().replace("_", "-")[:32].rstrip("-")
    caller_arn = sts.get_caller_identity()["Arn"]

    enc_policy = {"Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}], "AWSOwnedKey": True}
    aoss.create_security_policy(name=name, type="encryption", policy=json.dumps(enc_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_security_policy(name=name, type="encryption")))

    # The VPC endpoint admits the in-VPC runner; Bedrock reaches the collection as a source service.
    vpce_id = _private_vpc_endpoint(ctx)

    net_policy = [
        {
            "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
            "SourceServices": ["bedrock.amazonaws.com"],
        }
    ]
    aoss.create_security_policy(name=name, type="network", policy=json.dumps(net_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_security_policy(name=name, type="network")))

    data_policy = [
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{name}"], "Permission": ["aoss:*"]},
                {"ResourceType": "index", "Resource": [f"index/{name}/*"], "Permission": ["aoss:*"]},
            ],
            "Principal": [role_arn, caller_arn],
        }
    ]
    aoss.create_access_policy(name=name, type="data", policy=json.dumps(data_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_access_policy(name=name, type="data")))

    collection = aoss.create_collection(name=name, type="VECTORSEARCH")["createCollectionDetail"]
    collection_id = collection["id"]
    collection_arn = collection["arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_collection(id=collection_id)))

    active = _poll_until(
        lambda: aoss.batch_get_collection(ids=[collection_id])["collectionDetails"][0],
        lambda c: c["status"] == "ACTIVE",
        timeout_s=_COLLECTION_ACTIVE_TIMEOUT_S,
        interval_s=10.0,
    )
    index_name = f"{name}-idx"
    _create_vector_index(ctx, active["collectionEndpoint"], index_name)
    return collection_arn, index_name


def _create_vector_index(ctx, endpoint: str, index_name: str) -> None:
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection
    credentials = ctx.client("sts")._request_signer._credentials
    auth = AWSV4SignerAuth(credentials, ctx.region, "aoss")
    # The collection endpoint at the target's scheme, host and port; the route headers name the
    # collection when the target serves it at its own endpoint.
    route_url, route_headers = ctx.endpoint_route(endpoint)
    route = urlsplit(route_url)
    secure = route.scheme == "https"
    verify = ctx.http_verify
    _wait_resolvable(route.hostname, route.port or (443 if secure else 80))
    client = OpenSearch(
        hosts=[{"host": route.hostname, "port": route.port or (443 if secure else 80)}],
        http_auth=auth,
        use_ssl=secure,
        verify_certs=verify is not False,
        **({"ca_certs": verify} if isinstance(verify, str) else {}),
        headers=route_headers,
        connection_class=RequestsHttpConnection,
        timeout=60,
    )
    body = {
        "settings": {"index.knn": True},
        "mappings": {
            "properties": {
                "vector_field": {
                    "type": "knn_vector",
                    "dimension": _VECTOR_DIMENSION,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                "text_field": {"type": "text"},
                "metadata_field": {"type": "text", "index": False},
            }
        },
    }
    _create_index_when_authorized(client, index_name, body)


def _create_knowledge_base(ctx, role_arn: str, collection_arn: str, index_name: str) -> str:
    bedrock = ctx.client("bedrock-agent")
    deadline = time.monotonic() + 60.0
    while True:
        try:
            kb = bedrock.create_knowledge_base(
                name=ctx.unique_name("sim2real-kb-"),
                roleArn=role_arn,
                knowledgeBaseConfiguration={
                    "type": "VECTOR",
                    "vectorKnowledgeBaseConfiguration": {
                        "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDING_MODEL_ID}",
                    },
                },
                storageConfiguration={
                    "type": "OPENSEARCH_SERVERLESS",
                    "opensearchServerlessConfiguration": {
                        "collectionArn": collection_arn,
                        "vectorIndexName": index_name,
                        "fieldMapping": {
                            "vectorField": "vector_field",
                            "textField": "text_field",
                            "metadataField": "metadata_field",
                        },
                    },
                },
            )["knowledgeBase"]
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("AccessDeniedException", "ValidationException") and time.monotonic() < deadline:
                time.sleep(5.0)
                continue
            raise
    kb_id = kb["knowledgeBaseId"]
    ctx.on_cleanup(lambda: _teardown_knowledge_base(bedrock, kb_id))
    _poll_until(
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda k: k["status"] == "ACTIVE",
        timeout_s=180.0,
        interval_s=10.0,
    )
    return kb_id


def _create_s3_data_source(ctx, kb_id: str, num_docs: int = 1):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bedrock-kb-src-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _unless_gone(lambda: _empty_and_delete_bucket(ctx, bucket)))
    for i in range(num_docs):
        s3.put_object(
            Bucket=bucket,
            Key=f"doc-{i}.txt",
            Body=f"Sample knowledge base document number {i} used for ingestion testing.".encode(),
        )

    bedrock = ctx.client("bedrock-agent")
    ds = bedrock.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-ds-"),
        dataSourceConfiguration={"type": "S3", "s3Configuration": {"bucketArn": f"arn:aws:s3:::{bucket}"}},
    )["dataSource"]
    ds_id = ds["dataSourceId"]
    _poll_until(
        lambda: bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"],
        lambda d: d["status"] == "AVAILABLE",
        timeout_s=60.0,
        interval_s=5.0,
    )
    return ds_id, bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    s3 = ctx.client("s3")
    resp = s3.list_objects_v2(Bucket=bucket)
    for obj in resp.get("Contents", []):
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _wait_for_ingestion_job_status(ctx, kb_id, ds_id, job_id, statuses, timeout_s=600.0, interval_s=5.0):
    bedrock = ctx.client("bedrock-agent")
    return _poll_until(
        lambda: bedrock.get_ingestion_job(
            knowledgeBaseId=kb_id, dataSourceId=ds_id, ingestionJobId=job_id
        )["ingestionJob"],
        lambda j: j["status"] in statuses,
        timeout_s=timeout_s,
        interval_s=interval_s,
    )


def _wait_resolvable(host, port):
    """Poll name resolution of the collection endpoint until it resolves."""
    import socket

    deadline = time.monotonic() + _ENDPOINT_RESOLVE_TIMEOUT_S
    while True:
        try:
            socket.getaddrinfo(host, port)
            return
        except socket.gaierror as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"collection endpoint {host} did not resolve within {_ENDPOINT_RESOLVE_TIMEOUT_S}s: {exc}"
                ) from exc
        time.sleep(2)


def _create_index_when_authorized(client, index_name, body):
    """Create the index, retrying only the 403 or 401 a just-created data access or network policy
    returns while it propagates, then poll HEAD /<index> until the acknowledged index is visible."""
    from opensearchpy.exceptions import AuthenticationException, AuthorizationException

    not_yet_enforced = (AuthenticationException, AuthorizationException)
    authorized_by = time.monotonic() + _ACCESS_POLICY_PROPAGATION_S
    while True:
        try:
            client.indices.create(index=index_name, body=body)
            break
        except not_yet_enforced:
            if time.monotonic() >= authorized_by:
                raise
        time.sleep(2)
    # Enforcement reaches the collection's readers unevenly, so a reader can still answer 403 or
    # 401 after the create was authorized; that is retried until the later of the propagation
    # deadline and the visibility deadline.
    visible_by = time.monotonic() + _INDEX_VISIBLE_TIMEOUT_S
    while True:
        try:
            visible = client.indices.exists(index=index_name)
        except not_yet_enforced:
            if time.monotonic() >= max(authorized_by, visible_by):
                raise
        else:
            if visible:
                return
            if time.monotonic() >= visible_by:
                raise AssertionError(f"index {index_name} was not visible within {_INDEX_VISIBLE_TIMEOUT_S}s of its create")
        time.sleep(5.0)


#: A data source's delete and a knowledge base's delete both finish asynchronously (DELETING).
#: Under a data source's DELETE data deletion policy, the default, Bedrock removes the data
#: source's vectors from the collection as the KB role before the data source is gone, so the
#: collection, its policies and the role's access must outlive both deletes.
_KB_DELETE_TIMEOUT_S = 300.0


def _teardown_knowledge_base(bedrock, kb_id):
    """Delete each of the KB's data sources and wait until GetDataSource is not-found, then the KB
    and wait until GetKnowledgeBase is not-found. It is registered after the collection, its
    policies and the KB role, so it runs before their teardowns."""
    from botocore.exceptions import ClientError

    try:
        ds_ids = [
            summary["dataSourceId"]
            for page in bedrock.get_paginator("list_data_sources").paginate(knowledgeBaseId=kb_id)
            for summary in page["dataSourceSummaries"]
        ]
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        ds_ids = []
    for ds_id in ds_ids:
        _delete_until_gone(
            f"data source {ds_id}",
            lambda ds_id=ds_id: bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"],
            lambda ds_id=ds_id: bedrock.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        )
    _delete_until_gone(
        f"knowledge base {kb_id}",
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"],
        lambda: bedrock.delete_knowledge_base(knowledgeBaseId=kb_id),
    )


def _delete_until_gone(what, get, delete, timeout_s=_KB_DELETE_TIMEOUT_S, interval_s=5.0):
    """Delete the resource unless it is already DELETING, then poll ``get`` until it is not-found.
    DELETE_UNSUCCESSFUL raises with the resource's failureReasons, as does any other error."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    deleted = False
    while True:
        try:
            resource = get()
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        status = resource.get("status")
        if status == "DELETE_UNSUCCESSFUL":
            raise RuntimeError(f"{what} is DELETE_UNSUCCESSFUL: {resource.get('failureReasons')}")
        if not deleted and status != "DELETING":
            try:
                delete()
            except ClientError as err:
                if err.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
            continue
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{what} is still {status} {timeout_s}s after its delete")
        time.sleep(interval_s)


#: Error codes meaning the resource a teardown deletes is already gone.
_GONE_CODES = frozenset({"ResourceNotFoundException", "NoSuchBucket", "NoSuchEntity"})


def _unless_gone(delete):
    """Run a teardown's delete; an already-gone resource is fine, any other failure raises."""
    from botocore.exceptions import ClientError

    try:
        delete()
    except ClientError as err:
        if err.response.get("Error", {}).get("Code") not in _GONE_CODES:
            raise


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
