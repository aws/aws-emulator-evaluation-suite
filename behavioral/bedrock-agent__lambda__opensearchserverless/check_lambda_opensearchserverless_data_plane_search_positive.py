"""lambda-opensearchserverless-data-plane-search-positive."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile
from typing import Any

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "lambda-opensearchserverless-data-plane-search-positive"
GROUP = "data-plane"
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
    """A Lambda with a matching data access policy performs a signed search against the collection
    endpoint and gets back the document it indexed."""
    vpce_id = _private_vpc_endpoint(ctx)
    coll_name = _aoss_name(ctx, "sim2real-ds-", max_len=40)
    collection = _create_collection(ctx, coll_name)

    role_arn, _ = _create_lambda_role(
        ctx, [{"Effect": "Allow", "Action": "aoss:APIAccessAll", "Resource": "*"}]
    )
    _create_network_policy(ctx, coll_name, vpce_id)
    _create_data_access_policy(ctx, coll_name, [role_arn])

    active = _wait_collection_active(ctx, collection["id"])
    # The function dials the collection endpoint as published, through the VPC endpoint.
    endpoint = {"url": active["collectionEndpoint"].rstrip("/"), "headers": {}}

    fn_name = _create_lambda_function(ctx, role_arn)
    index = "items"

    write = _write_doc_until_allowed(ctx, fn_name, endpoint, index, "1", "hello-search")
    assert write.get("ok") is True, write

    hits = _poll_search_hits(ctx, fn_name, endpoint, index, "hello-search")
    assert hits >= 1, hits


IAM_TRUST_POLICY = json.dumps(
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

LAMBDA_CODE = """
import hashlib
import json
import os
import urllib.request
import urllib.error

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.session import Session


def handler(event, context):
    mode = event.get("mode", "api")
    if mode == "api":
        client = boto3.client("opensearchserverless")
        action = event["action"]
        params = event.get("params", {})
        try:
            method = getattr(client, action)
            resp = method(**params)
            resp.pop("ResponseMetadata", None)
            return {"ok": True, "result": resp}
        except Exception as exc:  # noqa: BLE001
            err = getattr(exc, "response", {}) or {}
            code = err.get("Error", {}).get("Code", type(exc).__name__)
            return {"ok": False, "error_code": code, "error_message": str(exc)}
    else:
        endpoint = event["endpoint"]
        http_method = event.get("method", "GET")
        path = event["path"]
        body = event.get("body")
        data = json.dumps(body).encode("utf-8") if body is not None else b""
        session = Session()
        credentials = session.get_credentials()
        region = os.environ["AWS_REGION"]
        url = endpoint["url"] + path
        headers = {
            "Content-Type": "application/json",
            "x-amz-content-sha256": hashlib.sha256(data).hexdigest(),
            **endpoint["headers"],
        }
        request = AWSRequest(method=http_method, url=url, data=data, headers=headers)
        SigV4Auth(credentials, "aoss", region).add_auth(request)
        req = urllib.request.Request(
            url, data=data if data else None, headers=dict(request.headers.items()), method=http_method
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return {"ok": True, "status": resp.status, "body": resp.read().decode("utf-8")}
        except urllib.error.HTTPError as exc:
            return {"ok": False, "status": exc.code, "body": exc.read().decode("utf-8")}
"""


def _zip_code(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()


def _aoss_name(ctx: Any, prefix: str, max_len: int = 32) -> str:
    raw = ctx.unique_name(prefix).lower()
    raw = re.sub(r"[^a-z0-9-]", "-", raw)
    raw = re.sub(r"-+", "-", raw).strip("-")
    if not raw or not raw[0].isalpha():
        raw = "s" + raw
    return raw[:max_len].rstrip("-")


def _create_lambda_role(ctx: Any, statements: list[dict[str, Any]]) -> tuple[str, str]:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-aoss-role-")
    iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=IAM_TRUST_POLICY,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    role_arn = iam.get_role(RoleName=role_name)["Role"]["Arn"]

    def _cleanup_role() -> None:
        try:
            iam.detach_role_policy(
                RoleName=role_name,
                PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role_policy(RoleName=role_name, PolicyName="aoss-access")
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=role_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_cleanup_role)
    iam.attach_role_policy(
        RoleName=role_name,
        PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
    )
    if statements:
        iam.put_role_policy(
            RoleName=role_name,
            PolicyName="aoss-access",
            PolicyDocument=json.dumps(
                {"Version": "2012-10-17", "Statement": statements}
            ),
        )
    return role_arn, role_name


def _create_lambda_function(ctx: Any, role_arn: str) -> str:
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-aoss-fn-")
    zip_bytes = _zip_code(LAMBDA_CODE)
    net = ctx.network()
    last_exc: Exception | None = None
    ctx.on_cleanup(lambda: _delete_lambda_log_group(ctx, fn_name))
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(1.0, min(60.0, left - 5.0)))
    while True:
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="index.handler",
                Code={"ZipFile": zip_bytes},
                Timeout=30,
                MemorySize=256,
                Tags={"sim2real": CHECK},
                # The private subnets reach the collection only through the check's VPC endpoint.
                VpcConfig={"SubnetIds": net.private_subnet_ids, "SecurityGroupIds": [net.security_group_id]},
            )
            break
        except lam.exceptions.InvalidParameterValueException as exc:
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(f"lambda function never became creatable: {last_exc}") from exc
            time.sleep(2)
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    _wait_lambda_active(ctx, fn_name)
    return fn_name


# A function attached to a VPC stays Pending while Lambda creates its network interfaces.
def _wait_lambda_active(ctx: Any, fn_name: str, timeout_s: float = 300.0) -> None:
    lam = ctx.client("lambda")
    left = ctx.time_left()
    deadline = time.monotonic() + (timeout_s if left is None else max(1.0, min(timeout_s, left - 5.0)))
    while time.monotonic() < deadline:
        state = lam.get_function(FunctionName=fn_name)["Configuration"]["State"]
        if state == "Active":
            return
        if state == "Failed":
            raise AssertionError("lambda function entered Failed state")
        time.sleep(2)
    raise AssertionError("lambda function did not become Active in time")


def _invoke(ctx: Any, fn_name: str, payload: dict[str, Any]) -> dict[str, Any]:
    lam = ctx.client("lambda")
    resp = lam.invoke(FunctionName=fn_name, Payload=json.dumps(payload).encode("utf-8"))
    body = json.loads(resp["Payload"].read())
    if resp.get("FunctionError"):
        raise AssertionError(f"lambda invocation raised an unhandled error: {body}")
    return body


def _create_collection(ctx: Any, name: str) -> dict[str, str]:
    client = ctx.client("opensearchserverless")
    resp = client.create_collection(
        name=name,
        type="SEARCH",
        encryptionConfig={"aWSOwnedKey": True},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    detail = resp["createCollectionDetail"]
    coll_id = detail["id"]
    ctx.on_cleanup(lambda: _delete_collection(ctx, coll_id))
    return {"id": coll_id, "arn": detail["arn"], "name": name}


def _delete_collection(ctx: Any, coll_id: str) -> None:
    client = ctx.client("opensearchserverless")
    try:
        client.delete_collection(id=coll_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _wait_collection_active(
    ctx: Any, coll_id: str, timeout_s: float = 900.0, interval_s: float = 20.0
) -> dict[str, Any]:
    client = ctx.client("opensearchserverless")
    deadline = time.monotonic() + timeout_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        resp = client.batch_get_collection(ids=[coll_id])
        details = resp.get("collectionDetails", [])
        if details:
            last = details[0]
            status = last["status"]
            if status == "ACTIVE":
                return last
            if status == "FAILED":
                raise AssertionError(
                    f"collection entered FAILED state: {last.get('failureMessage')}"
                )
        time.sleep(interval_s)
    raise AssertionError(
        f"collection did not become ACTIVE within {timeout_s}s; last={last}"
    )


def _create_network_policy(ctx: Any, collection_name: str, vpce_id: str) -> str:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-net-")
    policy = [
        {
            "Rules": [
                {
                    "ResourceType": "collection",
                    "Resource": [f"collection/{collection_name}"],
                }
            ],
            "AllowFromPublic": False,
            "SourceVPCEs": [vpce_id],
        }
    ]
    client.create_security_policy(name=name, type="network", policy=json.dumps(policy))
    ctx.on_cleanup(lambda: _delete_security_policy(ctx, name))
    return name


def _delete_security_policy(ctx: Any, name: str) -> None:
    client = ctx.client("opensearchserverless")
    try:
        client.delete_security_policy(name=name, type="network")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _create_data_access_policy(
    ctx: Any, collection_name: str, principal_arns: list[str]
) -> str:
    client = ctx.client("opensearchserverless")
    name = _aoss_name(ctx, "sim2real-dap-")
    policy = [
        {
            "Rules": [
                {
                    "ResourceType": "collection",
                    "Resource": [f"collection/{collection_name}"],
                    "Permission": [
                        "aoss:CreateCollectionItems",
                        "aoss:DescribeCollectionItems",
                    ],
                },
                {
                    "ResourceType": "index",
                    "Resource": [f"index/{collection_name}/*"],
                    "Permission": [
                        "aoss:CreateIndex",
                        "aoss:DescribeIndex",
                        "aoss:ReadDocument",
                        "aoss:WriteDocument",
                        "aoss:UpdateIndex",
                        "aoss:DeleteIndex",
                    ],
                },
            ],
            "Principal": principal_arns,
        }
    ]
    client.create_access_policy(name=name, type="data", policy=json.dumps(policy))
    ctx.on_cleanup(lambda: _delete_access_policy(ctx, name))
    return name


def _delete_access_policy(ctx: Any, name: str) -> None:
    client = ctx.client("opensearchserverless")
    try:
        client.delete_access_policy(name=name, type="data")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _write_doc(
    ctx: Any, fn_name: str, endpoint: dict[str, Any], index: str, doc_id: str, field_value: str
) -> dict[str, Any]:
    payload = {
        "mode": "http",
        "endpoint": endpoint,
        "method": "PUT",
        "path": f"/{index}/_doc/{doc_id}",
        "body": {"field": field_value},
    }
    return _invoke(ctx, fn_name, payload)


def _write_doc_until_allowed(
    ctx: Any,
    fn_name: str,
    endpoint: dict[str, Any],
    index: str,
    doc_id: str,
    field_value: str,
    timeout_s: float = 300.0,
    interval_s: float = 5.0,
) -> dict[str, Any]:
    """Data access policy propagation can lag collection ACTIVE by several minutes; poll until allowed,
    within the run's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (timeout_s if left is None else max(1.0, min(timeout_s, left - 30.0)))
    result: dict[str, Any] = {}
    while time.monotonic() < deadline:
        result = _write_doc(ctx, fn_name, endpoint, index, doc_id, field_value)
        if result.get("ok") or result.get("status") != 403:
            return result
        time.sleep(interval_s)
    return result


def _search(
    ctx: Any, fn_name: str, endpoint: dict[str, Any], index: str, query_text: str
) -> dict[str, Any]:
    payload = {
        "mode": "http",
        "endpoint": endpoint,
        "method": "POST",
        "path": f"/{index}/_search",
        "body": {"query": {"match": {"field": query_text}}},
    }
    return _invoke(ctx, fn_name, payload)


def _poll_search_hits(
    ctx: Any,
    fn_name: str,
    endpoint: dict[str, Any],
    index: str,
    query_text: str,
    timeout_s: float = 60.0,
    interval_s: float = 3.0,
) -> int:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        result = _search(ctx, fn_name, endpoint, index, query_text)
        if result.get("ok"):
            body = json.loads(result["body"])
            total = body.get("hits", {}).get("total", {}).get("value", 0)
            if total >= 1:
                return total
            last = total
        time.sleep(interval_s)
    raise AssertionError(
        f"search never returned a hit within {timeout_s}s; last count={last}"
    )


#: Lambda delivers a function's log lines asynchronously and creates the function's log group on
#: delivery, so a group deleted moments after the last invoke can be created again. Teardown deletes
#: it until it has stayed absent for this window, and raises if it is still being created after
#: three windows.
_LOG_GROUP_QUIET_S = 60.0


def _delete_lambda_log_group(ctx, function_name: str) -> None:
    """Delete the log group Lambda creates on a function's first log line, again whenever a late
    delivery creates it anew, until it stays absent for _LOG_GROUP_QUIET_S; one never created is
    fine. It runs after the function's own delete, so no new invoke writes to it."""
    logs = ctx.client("logs")
    name = f"/aws/lambda/{function_name}"
    started = time.monotonic()
    quiet_until = started + _LOG_GROUP_QUIET_S
    while True:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response.get("Error", {}).get("Code") != "ResourceNotFoundException":
                    raise
            quiet_until = time.monotonic() + _LOG_GROUP_QUIET_S
            if time.monotonic() - started > 3 * _LOG_GROUP_QUIET_S:
                raise RuntimeError(f"log group {name} is still being created after its deletes")
        if time.monotonic() >= quiet_until:
            return
        time.sleep(10.0)


#: The share of the suite's 900 s cleanup budget left to the VPC endpoint and its group, which are
#: deleted last, after the function's log-group teardown (up to four quiet windows).
_VPCE_TEARDOWN_S = 900.0 - 4 * _LOG_GROUP_QUIET_S - 60.0
#: An OpenSearch Serverless VPC endpoint reaches ACTIVE within minutes of its create.
_VPCE_ACTIVE_BUDGET_S = 600.0


def _private_vpc_endpoint(ctx) -> str:
    """An ACTIVE OpenSearch Serverless VPC endpoint in the run's private subnets whose group admits
    only the in-VPC runner and the network's group (the functions') on 443; teardown deletes it,
    waits until it is gone, then deletes the group."""
    ec2 = ctx.client("ec2")
    osc = ctx.client("opensearchserverless")
    net = ctx.network()
    held: list[float] = []

    def until() -> float:
        if not held:
            held.append(time.monotonic() + _VPCE_TEARDOWN_S)
        return held[0]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-aoss-vpce-"),
        Description="sim2real opensearchserverless VPC endpoint",
        VpcId=net.vpc_id,
    )["GroupId"]

    def _delete_group() -> None:
        # The endpoint's network interfaces can hold the group for a while after the endpoint is gone.
        deadline = until()
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)

    ctx.on_cleanup(_delete_group)
    functions = {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                 "UserIdGroupPairs": [{"GroupId": net.security_group_id}]}
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(443), functions])
    vpce_id = osc.create_vpc_endpoint(
        name=ctx.unique_name("sim2real-vpce-"),
        vpcId=net.vpc_id,
        subnetIds=net.private_subnet_ids,
        securityGroupIds=[sg_id],
    )["createVpcEndpointDetail"]["id"]

    def _delete_endpoint() -> None:
        deadline = until()
        while True:
            try:
                osc.delete_vpc_endpoint(id=vpce_id)
                break
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "ResourceNotFoundException":
                    return
                if code != "ConflictException" or time.monotonic() >= deadline:
                    raise
            time.sleep(2)
        while True:
            if not osc.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails"):
                return
            if time.monotonic() >= deadline:
                raise AssertionError(f"VPC endpoint {vpce_id} still present at the cleanup deadline")
            time.sleep(2)

    ctx.on_cleanup(_delete_endpoint)
    left = ctx.time_left()
    deadline = time.monotonic() + (
        _VPCE_ACTIVE_BUDGET_S if left is None else max(1.0, min(_VPCE_ACTIVE_BUDGET_S, left - 5.0))
    )
    status = None
    while time.monotonic() < deadline:
        details = osc.batch_get_vpc_endpoint(ids=[vpce_id]).get("vpcEndpointDetails", [])
        status = details[0].get("status") if details else None
        if status == "ACTIVE":
            return vpce_id
        if status == "FAILED":
            break
        time.sleep(2)
    raise AssertionError(f"VPC endpoint {vpce_id} did not become ACTIVE (last status {status!r})")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
