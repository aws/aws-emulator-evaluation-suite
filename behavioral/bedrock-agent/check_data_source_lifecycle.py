"""data-source-lifecycle."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from behavioral_harness import tags

CHECK = "data-source-lifecycle"
GROUP = "state-machine"
SERVICES = ["bedrock-agent"]

_EMBEDDING_MODEL = "amazon.titan-embed-text-v2:0"
_EMBEDDING_DIMS = 1024
_VECTOR_FIELD = "bedrock-knowledge-base-default-vector"
_TEXT_FIELD = "AMAZON_BEDROCK_TEXT_CHUNK"
_METADATA_FIELD = "AMAZON_BEDROCK_METADATA"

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


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation", "dp:native", "net:private", "plane:data",
      "resource:account-singleton:aoss-vpc-endpoint")
def run(ctx) -> None:
    """DataSource reaches AVAILABLE right after CreateDataSource against a real
    knowledge base, and is unretrievable via GetDataSource after DeleteDataSource."""
    bedrock = ctx.client("bedrock-agent")
    bucket_name, bucket_arn = _create_s3_bucket(ctx)
    role_name, role_arn = _create_kb_role(ctx)
    collection = _create_aoss_vector_collection(ctx, extra_principals=[role_arn])
    _attach_kb_role_policy(ctx, role_name, collection["arn"], bucket_arn)
    _create_vector_index(ctx, collection["endpoint"], collection["name"])

    kb_id = _create_knowledge_base_with_retry(
        bedrock,
        name=ctx.unique_name("sim2real-kb-"),
        roleArn=role_arn,
        tags={"sim2real:managed": "true"},
        knowledgeBaseConfiguration={
            "type": "VECTOR",
            "vectorKnowledgeBaseConfiguration": {
                "embeddingModelArn": f"arn:aws:bedrock:{ctx.region}::foundation-model/{_EMBEDDING_MODEL}",
                "embeddingModelConfiguration": {
                    "bedrockEmbeddingModelConfiguration": {"dimensions": _EMBEDDING_DIMS}
                },
            },
        },
        storageConfiguration={
            "type": "OPENSEARCH_SERVERLESS",
            "opensearchServerlessConfiguration": {
                "collectionArn": collection["arn"],
                "vectorIndexName": collection["name"] + "-index",
                "fieldMapping": {
                    "vectorField": _VECTOR_FIELD,
                    "textField": _TEXT_FIELD,
                    "metadataField": _METADATA_FIELD,
                },
            },
        },
    )
    ctx.on_cleanup(lambda: _teardown_knowledge_base(bedrock, kb_id))
    _poll_until(
        lambda: bedrock.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "FAILED"),
        timeout_s=120,
    )

    data_source = bedrock.create_data_source(
        knowledgeBaseId=kb_id,
        name=ctx.unique_name("sim2real-ds-"),
        dataSourceConfiguration={
            "type": "S3",
            "s3Configuration": {"bucketArn": bucket_arn},
        },
    )["dataSource"]
    ds_id = data_source["dataSourceId"]

    status = _poll_until(
        lambda: bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)["dataSource"][
            "status"
        ],
        lambda s: s in ("AVAILABLE", "FAILED"),
        timeout_s=60,
    )
    assert status == "AVAILABLE", f"expected AVAILABLE, got {status}"

    bedrock.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    code, message = _error(
        lambda: bedrock.get_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id),
        timeout_s=60,
    )
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code}"
    expected = f"DataSource with id {ds_id} is not found."
    assert message == expected, f"expected {expected!r}, got {message!r}"

    second_delete_code, second_delete_message = _error(
        lambda: bedrock.delete_data_source(knowledgeBaseId=kb_id, dataSourceId=ds_id)
    )
    assert second_delete_code == "ResourceNotFoundException", (
        f"expected a delete of the already-deleted data source to fail not-found, "
        f"got {second_delete_code}"
    )
    expected_delete = f"DataSource with id {ds_id} in knowledgeBase with id {kb_id} is not found."
    assert second_delete_message == expected_delete, (
        f"expected {expected_delete!r}, got {second_delete_message!r}"
    )


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=5.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last value={last!r}")


def _error(fn, *, timeout_s=0.0, interval_s=5.0):
    """Call fn() until it is refused; return the refusal's (code, message). A call that still
    succeeds once timeout_s has passed raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() >= deadline:
            raise AssertionError("expected the call to be refused, but it succeeded")
        time.sleep(interval_s)


def _is_transient_kb_create_error(exc):
    """CreateKnowledgeBase validates the role and the AOSS access policy synchronously, and both
    are eventually consistent: a role attached moments ago reads back AccessDeniedException, and
    an AOSS data-access policy that has not yet propagated reads back as the storage config being
    "invalid" with the real cause buried in a nested OpenSearch 403. Observed on real AWS replay,
    not assumed — anything outside these two shapes (e.g. a malformed request) is a real defect and
    must surface immediately."""
    code = exc.response["Error"]["Code"]
    if code == "AccessDeniedException":
        return True
    if code != "ValidationException":
        return False
    msg = str(exc)
    # Three shapes seen on real-AWS replay, all within seconds of creating the access policy and
    # the vector index: a nested `security_exception 403`, a nested `http_exception ... 401`, and
    # `no such index [<name>]` for the index this same run just created. All wrap the same
    # "storage configuration provided is invalid" message — the common cause is AOSS's data plane
    # (authorization or the index itself) not yet reflecting a write from moments ago.
    if "storage configuration provided is invalid" not in msg:
        return False
    return any(s in msg for s in ("403", "401", "security_exception", "no such index"))


def _create_knowledge_base_with_retry(bedrock, deadline_s=_ACCESS_POLICY_PROPAGATION_S, interval_s=10.0, **kwargs):
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + deadline_s
    while True:
        try:
            return bedrock.create_knowledge_base(**kwargs)["knowledgeBase"]["knowledgeBaseId"]
        except ClientError as exc:
            if not _is_transient_kb_create_error(exc):
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"create_knowledge_base did not succeed within {deadline_s}s of role/access-"
                    f"policy creation: {exc}"
                ) from exc
            time.sleep(interval_s)


def _create_s3_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-bakb-ds-").lower()
    kwargs = {"Bucket": name}
    # S3 API quirk, not a region assumption: CreateBucket rejects a CreateBucketConfiguration for
    # the us-east-1 default region, whatever ctx.region actually is.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real:managed", "Value": "true"}]}
    )

    def _cleanup():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(lambda: _unless_gone(_cleanup))
    return name, f"arn:aws:s3:::{name}"


def _create_kb_role(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-bakb-role-")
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
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role(RoleName=role_name)))
    return role_name, role_arn


def _attach_kb_role_policy(ctx, role_name, collection_arn, bucket_arn=None):
    iam = ctx.client("iam")
    statements = [
        {
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel"],
            "Resource": f"arn:aws:bedrock:*::foundation-model/{_EMBEDDING_MODEL}",
        },
        {"Effect": "Allow", "Action": ["aoss:APIAccessAll"], "Resource": collection_arn},
    ]
    if bucket_arn:
        statements.append(
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            }
        )
    policy_doc = {"Version": "2012-10-17", "Statement": statements}
    iam.put_role_policy(RoleName=role_name, PolicyName="kb-access", PolicyDocument=json.dumps(policy_doc))
    ctx.on_cleanup(lambda: _unless_gone(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="kb-access")))


def _create_aoss_vector_collection(ctx, extra_principals=None):
    aoss = ctx.client("opensearchserverless")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2realds").lower().replace("_", "-")[:32].strip("-")
    caller_arn = sts.get_caller_identity()["Arn"]
    principals = [caller_arn, *(extra_principals or [])]

    enc_policy = {
        "Rules": [{"ResourceType": "collection", "Resource": [f"collection/{name}"]}],
        "AWSOwnedKey": True,
    }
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

    access_policy = [
        {
            "Rules": [
                {"ResourceType": "collection", "Resource": [f"collection/{name}"], "Permission": ["aoss:*"]},
                {"ResourceType": "index", "Resource": [f"index/{name}/*"], "Permission": ["aoss:*"]},
            ],
            "Principal": principals,
        }
    ]
    aoss.create_access_policy(name=name, type="data", policy=json.dumps(access_policy))
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_access_policy(name=name, type="data")))

    detail = aoss.create_collection(
        name=name,
        type="VECTORSEARCH",
        tags=[{"key": "sim2real:managed", "value": "true"}],
    )["createCollectionDetail"]
    collection_id = detail["id"]
    ctx.on_cleanup(lambda: _unless_gone(lambda: aoss.delete_collection(id=collection_id)))

    final = _poll_until(
        lambda: aoss.batch_get_collection(ids=[collection_id])["collectionDetails"][0],
        lambda d: d["status"] in ("ACTIVE", "FAILED"),
        timeout_s=_COLLECTION_ACTIVE_TIMEOUT_S,
        interval_s=15,
    )
    if final["status"] != "ACTIVE":
        raise AssertionError("OpenSearch Serverless collection did not become ACTIVE")
    return {"arn": final["arn"], "endpoint": final["collectionEndpoint"], "name": name}


def _create_vector_index(ctx, endpoint, collection_name, dims=_EMBEDDING_DIMS):
    from opensearchpy import AWSV4SignerAuth, OpenSearch, RequestsHttpConnection

    # Sign the OpenSearch data-plane calls with the credentials of a ctx-built client, so the
    # index is created as the same identity the rest of the check runs as.
    creds = ctx.client("sts")._request_signer._credentials
    auth = AWSV4SignerAuth(creds, ctx.region, "aoss")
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
                _VECTOR_FIELD: {
                    "type": "knn_vector",
                    "dimension": dims,
                    "method": {"name": "hnsw", "engine": "faiss", "space_type": "l2"},
                },
                _TEXT_FIELD: {"type": "text", "index": True},
                _METADATA_FIELD: {"type": "text", "index": False},
            }
        },
    }
    index_name = collection_name + "-index"
    _create_index_when_authorized(client, index_name, body)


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
