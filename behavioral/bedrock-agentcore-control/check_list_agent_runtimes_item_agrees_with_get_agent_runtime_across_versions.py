"""list-agent-runtimes-item-agrees-with-get-agent-runtime-across-versions."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-agent-runtimes-item-agrees-with-get-agent-runtime-across-versions"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_FIELDS = (
    "agentRuntimeArn", "agentRuntimeId", "agentRuntimeName", "agentRuntimeVersion", "description",
    "lastUpdatedAt", "status",
)


# A stdlib HTTP agent: GET /ping reports health and POST /invocations names its build.
_SERVER = """\
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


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
        self._send({"build": "BUILD"})


HTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _code_bucket(ctx, s3) -> str:
    """A private bucket holding the runtime's code packages; emptied and deleted at the end."""
    bucket = "".join(c if c.isalnum() else "-" for c in ctx.unique_name("sim2real-artrel").lower())
    bucket = bucket.strip("-")[:63]
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _drop_bucket(s3, bucket: str) -> None:
    try:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _package(s3, bucket: str, label: str) -> dict:
    """Upload a one-file Python package and return the artifact that points at it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent.py", _SERVER.replace("BUILD", label))
    key = f"packages/{label}.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=buf.getvalue())
    return {"codeConfiguration": {
        "code": {"s3": {"bucket": bucket, "prefix": key}},
        "runtime": "PYTHON_3_12",
        "entryPoint": ["agent.py"],
    }}


def _execution_role(ctx, iam, bucket: str) -> str:
    """A runtime execution role that reads only the code bucket and writes only runtime logs."""
    name = ctx.unique_name("sim2real-artrel-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="read-own-code",
                        PolicyDocument=json.dumps(grants))
    # fixed-wait: IAM exposes no signal that a new role is assumable; the create below retries too.
    time.sleep(10)
    return arn


def _drop_role(iam, name: str) -> None:
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _settle(bac, runtime_id: str, *, budget_s: float = 240.0) -> dict:
    """GetAgentRuntime once the runtime has left CREATING and UPDATING."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_agent_runtime(agentRuntimeId=runtime_id)
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime still {got['status']!r} after {budget_s}s")
        time.sleep(2)


def _listed(bac, runtime_id: str) -> dict | None:
    """The ListAgentRuntimes item for ``runtime_id``, following every page, or None."""
    kwargs: dict = {"maxResults": 100}
    while True:
        page = bac.list_agent_runtimes(**kwargs)
        for item in page["agentRuntimes"]:
            if item["agentRuntimeId"] == runtime_id:
                return item
        token = page.get("nextToken")
        if not token:
            return None
        kwargs["nextToken"] = token


def _agree(bac, runtime_id: str, *, budget_s: float = 60.0) -> tuple[dict, dict]:
    """Poll until the list item and GetAgentRuntime agree on every summary field."""
    deadline = time.monotonic() + budget_s
    while True:
        got = bac.get_agent_runtime(agentRuntimeId=runtime_id)
        item = _listed(bac, runtime_id)
        if item is not None and all(item.get(f) == got.get(f) for f in _FIELDS):
            return item, got
        if time.monotonic() > deadline:
            diff = ("absent from ListAgentRuntimes" if item is None else
                    {f: (item.get(f), got.get(f)) for f in _FIELDS if item.get(f) != got.get(f)})
            raise AssertionError(f"ListAgentRuntimes and GetAgentRuntime disagree: {diff!r}")
        time.sleep(2)


def _reap_log_group(logs, name: str, *, reads: int = 3, budget_s: float = 120.0) -> None:
    """Delete log group ``name`` until three consecutive reads find it absent; raise otherwise."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still reappearing after {budget_s}s")
            time.sleep(2)


def _drop_runtime(bac, runtime_id: str, *, budget_s: float = 240.0) -> None:
    """Delete the runtime once settled and wait until it reads as not found."""
    deadline = time.monotonic() + budget_s
    asked = False
    while True:
        try:
            status = bac.get_agent_runtime(agentRuntimeId=runtime_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not asked and status not in ("CREATING", "UPDATING", "DELETING"):
            bac.delete_agent_runtime(agentRuntimeId=runtime_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"runtime still {status!r} after {budget_s}s of teardown")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A runtime's ListAgentRuntimes item agrees with GetAgentRuntime on every summary field, and
    after an update both name the new version and description.
    """
    bac = ctx.client("bedrock-agentcore-control")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    bucket = _code_bucket(ctx, s3)
    role_arn = _execution_role(ctx, iam, bucket)
    name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2realartrel"))[:48]
    first = _package(s3, bucket, "first")

    created = None
    for attempt in range(10):
        try:
            created = bac.create_agent_runtime(
                agentRuntimeName=name, description="sim2real runtime, first build",
                agentRuntimeArtifact=first, roleArn=role_arn,
                networkConfiguration={"networkMode": "PUBLIC"}, protocolConfiguration={"serverProtocol": "HTTP"}, tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role is refused until the service can assume it.
            if exc.response["Error"]["Code"] not in ("ValidationException",
                                                     "AccessDeniedException") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    runtime_id = created["agentRuntimeId"]
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda rid=runtime_id: _reap_log_group(
        logs, f"/aws/bedrock-agentcore/runtimes/{rid}-DEFAULT"))
    ctx.on_cleanup(lambda rid=runtime_id: _drop_runtime(bac, rid))
    assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", runtime_id), (
        f"the agentRuntimeId is not the name, a hyphen and ten alphanumerics: "
        f"{len(runtime_id)} chars"
    )
    assert re.fullmatch(
        rf"arn:aws[^:]*:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}"
        rf":runtime/{re.escape(runtime_id)}",
        created["agentRuntimeArn"],
    ), "the agentRuntimeArn is not this account's and Region's runtime ARN for the agentRuntimeId"

    ready = _settle(bac, runtime_id)
    assert ready["status"] == "READY", (
        f"the new runtime settled on {ready['status']!r}: {ready.get('failureReason')!r}"
    )
    item, got = _agree(bac, runtime_id)
    assert (item["agentRuntimeName"], item["description"], item["agentRuntimeVersion"]) == (
        name, "sim2real runtime, first build", "1"
    ), f"the first item reports name/description/version {item['agentRuntimeName']!r}/" \
       f"{item['description']!r}/{item['agentRuntimeVersion']!r}"
    assert item["agentRuntimeArn"] == created["agentRuntimeArn"], (
        "the listed ARN differs from the one CreateAgentRuntime returned"
    )

    bac.update_agent_runtime(
        agentRuntimeId=runtime_id, description="sim2real runtime, second build",
        agentRuntimeArtifact=_package(s3, bucket, "second"), roleArn=role_arn,
        networkConfiguration={"networkMode": "PUBLIC"}, protocolConfiguration={"serverProtocol": "HTTP"},
    )
    again = _settle(bac, runtime_id)
    assert again["status"] == "READY", (
        f"the updated runtime settled on {again['status']!r}: {again.get('failureReason')!r}"
    )
    item2, got2 = _agree(bac, runtime_id)
    assert (item2["agentRuntimeVersion"], item2["description"]) == (
        "2", "sim2real runtime, second build"
    ), f"after the update the item reports version {item2['agentRuntimeVersion']!r}, " \
       f"description {item2['description']!r}"
    assert item2["lastUpdatedAt"] > got["lastUpdatedAt"], (
        f"lastUpdatedAt did not advance: {got['lastUpdatedAt']!r} then {item2['lastUpdatedAt']!r}"
    )
    pinned = bac.get_agent_runtime(agentRuntimeId=runtime_id, agentRuntimeVersion="1")
    assert pinned["description"] == "sim2real runtime, first build", (
        f"version 1 now reads description {pinned['description']!r}"
    )
    assert got2["agentRuntimeArn"] == item["agentRuntimeArn"], "the update changed the runtime ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
