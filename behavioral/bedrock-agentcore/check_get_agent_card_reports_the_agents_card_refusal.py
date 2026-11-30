"""get-agent-card-reports-the-agents-card-refusal."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-agent-card-reports-the-agents-card-refusal"
GROUP = "runtime-a2a"
SERVICES = ["bedrock-agentcore"]

# A stdlib A2A server: it serves its card, except to a session whose id ends in "nocard".
_AGENT = '''
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

CARD = {"name": "NAME", "description": "card fixture", "protocolVersion": "0.3.0",
        "version": "1.0.0", "url": "http://localhost:9000/", "capabilities": {},
        "defaultInputModes": ["text"], "defaultOutputModes": ["text"], "skills": []}


class Agent(BaseHTTPRequestHandler):
    def reply(self, status, doc):
        raw = json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        session = self.headers.get("X-Amzn-Bedrock-AgentCore-Runtime-Session-Id", "")
        if self.path.startswith("/ping"):
            self.reply(200, {"status": "Healthy"})
        elif self.path.startswith("/.well-known/agent-card.json") and not session.endswith("nocard"):
            self.reply(200, CARD)
        else:
            self.reply(404, {"error": "no card here"})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply(200, {"jsonrpc": "2.0", "id": 1, "result": {}})


HTTPServer(("0.0.0.0", 9000), Agent).serve_forever()
'''


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refusal(call):
    """(code, message, status) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        e = err.response["Error"]
        return e["Code"], e.get("Message", ""), err.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(fn, *codes):
    try:
        fn()
    except ClientError as err:
        if err.response["Error"]["Code"] not in codes:
            raise


def _empty_and_drop_bucket(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    _gone(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")


def _drop_role(iam, role, policy):
    _gone(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")
    _gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")


def _retire_runtime(control, runtime_id, budget_s=600.0):
    """Delete the runtime, then wait until GetAgentRuntime answers not found."""
    _gone(lambda: control.delete_agent_runtime(agentRuntimeId=runtime_id), "ResourceNotFoundException")
    stop = time.monotonic() + budget_s
    while time.monotonic() < stop:
        try:
            control.get_agent_runtime(agentRuntimeId=runtime_id)
        except ClientError as err:
            if err.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"agent runtime still readable {budget_s}s after its delete")


def _reap_log_groups(logs, prefix, clean_reads=3, budget_s=120.0):
    """Delete every log group under ``prefix`` until several reads in a row find none."""
    stop = time.monotonic() + budget_s
    clean = 0
    while clean < clean_reads:
        names = [g["logGroupName"] for g in
                 logs.describe_log_groups(logGroupNamePrefix=prefix)["logGroups"]]
        clean = 0 if names else clean + 1
        for name in names:
            _gone(lambda n=name: logs.delete_log_group(logGroupName=n), "ResourceNotFoundException")
        if clean < clean_reads:
            if time.monotonic() > stop:
                raise AssertionError(f"log groups under the runtime prefix kept returning: {names!r}")
            time.sleep(2.0)


def _package(name):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _AGENT.replace("NAME", name))
    return buf.getvalue()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetAgentCard relays the A2A agent's own card, and when the agent refuses the card request
    for a session, it reports that refusal instead of a card.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    bucket = ctx.unique_name("sim2real-card-code").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda b=bucket: _empty_and_drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    card_name = "sim2real-card-" + uuid.uuid4().hex[:12]
    s3.put_object(Bucket=bucket, Key="agent/code.zip", Body=_package(card_name))

    role = ctx.unique_name("sim2real-card-rt")[:64]
    policy = "runtime-basics"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy))
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents", "logs:DescribeLogStreams"],
             "Resource": "*"}]}))

    runtime_name = "sim2real_card_" + uuid.uuid4().hex[:10]
    made = None
    for attempt in range(8):
        try:
            made = control.create_agent_runtime(
                agentRuntimeName=runtime_name, roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": "agent/code.zip"}},
                    "runtime": "PYTHON_3_12", "entryPoint": ["main.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "A2A"},
                tags={"sim2real": CHECK})
            break
        except ClientError as err:
            # A role created moments ago may not yet be assumable by the service.
            if err.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException") \
                    or attempt == 7:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 30.0))
    runtime_id, runtime_arn = made["agentRuntimeId"], made["agentRuntimeArn"]
    # The runtime writes a log group of its own; LIFO reaps it after the runtime is gone.
    ctx.on_cleanup(lambda r=runtime_id: _reap_log_groups(logs, f"/aws/bedrock-agentcore/runtimes/{r}"))
    ctx.on_cleanup(lambda r=runtime_id: _retire_runtime(control, r))

    state = made["status"]
    stop = time.monotonic() + _budget_s(ctx, 600.0, 200.0)
    while state != "READY":
        if time.monotonic() >= stop:
            raise AssertionError(f"the agent runtime was still {state!r} at the deadline, expected 'READY'")
        time.sleep(2.0)
        state = control.get_agent_runtime(agentRuntimeId=runtime_id)["status"]

    allowed = uuid.uuid4().hex + "-card-allowed"
    served = data.get_agent_card(agentRuntimeArn=runtime_arn, runtimeSessionId=allowed)
    assert served["statusCode"] == 200, f"the served card came with statusCode {served['statusCode']!r}"
    assert served["agentCard"].get("name") == card_name, (
        f"GetAgentCard relayed a card named {served['agentCard'].get('name')!r}, not the agent's own"
    )
    assert served["runtimeSessionId"] == allowed, "the response named another runtime session id"

    got = _refusal(lambda: data.get_agent_card(agentRuntimeArn=runtime_arn,
                                               runtimeSessionId=uuid.uuid4().hex + "-nocard"))
    want = ("RuntimeClientError", "Received error (404) from agent card endpoint. "
            "Please check your CloudWatch logs for more information.", 424)
    assert got == want, f"the agent's 404 for its card was reported as {got!r}, expected {want!r}"

    again = data.get_agent_card(agentRuntimeArn=runtime_arn, runtimeSessionId=allowed)
    assert again["agentCard"].get("name") == card_name and again["statusCode"] == 200, (
        f"after the refusal the allowed session got statusCode {again['statusCode']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
