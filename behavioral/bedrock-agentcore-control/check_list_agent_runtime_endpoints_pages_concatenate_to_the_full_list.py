"""list-agent-runtime-endpoints-pages-concatenate-to-the-full-list."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-agent-runtime-endpoints-pages-concatenate-to-the-full-list"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

# The HTTP contract: serve on 0.0.0.0:8080, answer GET /ping and POST /invocations.
_AGENT = """import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Agent(BaseHTTPRequestHandler):
    def _send(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send({"status": "Healthy"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self._send({"answer": "ok"})


ThreadingHTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _ident(ctx, stem: str) -> str:
    """A runtime or endpoint name: a letter, then letters, digits and underscores, 48 at most."""
    raw = ctx.unique_name(stem)
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _gone_ok(undo, *codes: str):
    """A teardown that treats only the named not-found codes as already deleted."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _wait(read, done, what: str, budget_s: float = 300.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _absent(read):
    """None once ``read`` raises ResourceNotFoundException, else what it returned."""
    try:
        return read()
    except ClientError as err:
        if err.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_runtime(bac, runtime_id: str) -> None:
    """Delete the runtime unless a read already finds it gone: a delete of a deleted runtime is
    answered AccessDeniedException, not ResourceNotFoundException."""
    if _absent(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id)) is None:
        return
    bac.delete_agent_runtime(agentRuntimeId=runtime_id)
    _wait(lambda: _absent(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id)),
          lambda r: r is None, "the runtime delete", budget_s=300.0)


def _code_bucket(ctx, s3) -> tuple[str, str]:
    bucket = ctx.unique_name("sim2real-are-pages-").lower()[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    key = "agent/package.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _AGENT)
    s3.put_object(Bucket=bucket, Key=key, Body=buf.getvalue())
    ctx.on_cleanup(_gone_ok(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchBucket"))
    return bucket, key


def _runtime_role(ctx, iam, runtime_name: str) -> str:
    """An execution role with the direct-code-deploy permissions, scoped to this runtime's logs."""
    name = ctx.unique_name("sim2real-are-pages-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    role = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    groups = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:"
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["logs:DescribeLogStreams", "logs:CreateLogGroup"],
         "Resource": f"{groups}/aws/bedrock-agentcore/runtimes/*"},
        {"Effect": "Allow", "Action": "logs:PutResourcePolicy",
         "Resource": f"{groups}/aws/bedrock-agentcore/runtimes/{runtime_name}-*"},
        {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": f"{groups}*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{groups}/aws/bedrock-agentcore/runtimes/*:log-stream:*"},
        {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
         "Condition": {"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}}},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="runtime-logs", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime-logs"), "NoSuchEntity"
    ))
    return role["Arn"]


def _reap_runtime_logs(logs, held: dict) -> None:
    """Delete the log groups the service opened for this runtime until none come back."""
    if "id" not in held:
        return
    prefix = f"/aws/bedrock-agentcore/runtimes/{held['id']}-"
    clean = 0
    for _ in range(10):
        found = logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]
        if not found:
            clean += 1
            if clean == 3:
                return
        for group in found:
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group["logGroupName"])
            except ClientError as err:
                if err.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        time.sleep(2)
    raise AssertionError(f"log groups under {prefix} kept reappearing")


def _create_runtime(bac, request: dict) -> dict:
    """CreateAgentRuntime, retried while a role created moments ago is not yet assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return bac.create_agent_runtime(**request)
        except ClientError as err:
            if err.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _endpoint_arns(bac, runtime_id: str, page_size=None) -> tuple[list, int]:
    """Every endpoint ARN the listing returns, in order, and the number of pages read."""
    arns, pages = [], 0
    kwargs = {"agentRuntimeId": runtime_id}
    if page_size:
        kwargs["maxResults"] = page_size
    while True:
        page = bac.list_agent_runtime_endpoints(**kwargs)
        pages += 1
        items = page["runtimeEndpoints"]
        if page_size:
            assert len(items) <= page_size, f"a page of size {page_size} held {len(items)} items"
        arns.extend(e["agentRuntimeEndpointArn"] for e in items)
        if not page.get("nextToken"):
            return arns, pages
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAgentRuntimeEndpoints read one item per page returns, across its pages, exactly the
    endpoints the unpaged listing returns, each once, including every endpoint created.
    """
    bac = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    bucket, key = _code_bucket(ctx, s3)
    runtime_name = _ident(ctx, "sim2real_arepg_")
    role_arn = _runtime_role(ctx, iam, runtime_name)
    held: dict = {}
    ctx.on_cleanup(lambda: _reap_runtime_logs(logs, held))

    runtime = _create_runtime(bac, {
        "agentRuntimeName": runtime_name,
        "agentRuntimeArtifact": {"codeConfiguration": {
            "code": {"s3": {"bucket": bucket, "prefix": key}},
            "runtime": "PYTHON_3_12",
            "entryPoint": ["main.py"],
        }},
        "roleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"},
        "tags": {"sim2real": CHECK},
    })
    runtime_id = runtime["agentRuntimeId"]
    held["id"] = runtime_id
    ctx.on_cleanup(lambda rid=runtime_id: _drop_runtime(bac, rid))
    assert re.fullmatch(re.escape(runtime_name) + r"-[a-zA-Z0-9]{10}", runtime_id), (
        f"the runtime id of length {len(runtime_id)} is not the name, a hyphen and a "
        "10-character suffix"
    )
    runtime_arn = (
        rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:runtime/"
        + re.escape(runtime_id)
    )
    ready = _wait(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id),
                  lambda r: r["status"] not in ("CREATING", "UPDATING"), "the runtime")
    assert ready["status"] == "READY", (
        f"the runtime settled as {ready['status']!r}: {ready.get('failureReason')!r}"
    )

    named = []
    for stem in ("sim2real_ep_a_", "sim2real_ep_b_", "sim2real_ep_c_"):
        endpoint_name = _ident(ctx, stem)
        endpoint = bac.create_agent_runtime_endpoint(
            agentRuntimeId=runtime_id, name=endpoint_name, tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(_gone_ok(
            lambda n=endpoint["endpointName"]: bac.delete_agent_runtime_endpoint(
                agentRuntimeId=runtime_id, endpointName=n),
            "ResourceNotFoundException",
        ))
        assert endpoint["endpointName"] == endpoint_name, (
            f"the endpoint was created as {endpoint['endpointName']!r}, asked {endpoint_name!r}"
        )
        assert re.fullmatch(
            runtime_arn + "/runtime-endpoint/" + re.escape(endpoint_name),
            endpoint["agentRuntimeEndpointArn"],
        ), "an endpoint ARN is not its runtime's ARN followed by /runtime-endpoint/ and its name"
        named.append(endpoint)
    for endpoint in named:
        state = _wait(
            lambda n=endpoint["endpointName"]: bac.get_agent_runtime_endpoint(
                agentRuntimeId=runtime_id, endpointName=n),
            lambda r: r["status"] not in ("CREATING", "UPDATING"), "an endpoint",
        )
        assert state["status"] == "READY", f"an endpoint settled as {state['status']!r}"

    created = {e["agentRuntimeEndpointArn"] for e in named}
    whole, _ = _wait(lambda: _endpoint_arns(bac, runtime_id),
                     lambda r: created <= set(r[0]), "the unpaged listing", budget_s=60.0)
    paged, pages = _endpoint_arns(bac, runtime_id, page_size=1)

    assert len(paged) == len(set(paged)), f"the paged listing repeated an endpoint: {paged!r}"
    assert sorted(paged) == sorted(whole), (
        f"pages of one held {len(paged)} endpoints, the unpaged listing {len(whole)}; "
        f"only in pages: {sorted(set(paged) - set(whole))!r}, "
        f"only unpaged: {sorted(set(whole) - set(paged))!r}"
    )
    assert pages >= len(created), (
        f"{len(paged)} endpoints at one per page came back in {pages} page(s)"
    )

    for endpoint in named:
        bac.delete_agent_runtime_endpoint(
            agentRuntimeId=runtime_id, endpointName=endpoint["endpointName"])
    for endpoint in named:
        _wait(lambda n=endpoint["endpointName"]: _absent(
                  lambda: bac.get_agent_runtime_endpoint(agentRuntimeId=runtime_id, endpointName=n)),
              lambda r: r is None, "an endpoint delete")
    _wait(lambda: _endpoint_arns(bac, runtime_id, page_size=1),
          lambda r: not created & set(r[0]), "the listing after the endpoint deletes", budget_s=60.0)

    bac.delete_agent_runtime(agentRuntimeId=runtime_id)
    _wait(lambda: _absent(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id)),
          lambda r: r is None, "the runtime delete", budget_s=600.0)
    _reap_runtime_logs(logs, held)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
