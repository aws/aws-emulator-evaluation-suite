"""runtime-command-output-past-response-cap-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "runtime-command-output-past-response-cap-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_STREAM = "application/vnd.amazon.eventstream"
# Creating and deleting a code runtime takes minutes.
_RUNTIME_WAIT_S = 600.0
_SMALL = 1_000_000
_LARGE = 110_000_000
# The response cap, 100 MiB, counted over the whole streamed response.
_CAP = 104_857_600
_SERVER = """\
from http.server import BaseHTTPRequestHandler, HTTPServer


class Idle(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/ping" else 404)
        self.end_headers()

    def do_POST(self):
        self.send_response(204)
        self.end_headers()


HTTPServer(("0.0.0.0", 8080), Idle).serve_forever()
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(read) -> bool:
    try:
        read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _runtime(ctx) -> str:
    """A READY code runtime whose package sits in the check's own bucket."""
    s3, iam, ctl = ctx.client("s3"), ctx.client("iam"), ctx.client("bedrock-agentcore-control")
    bucket = ctx.unique_name("sim2real-cmdcap-").lower()[:63]
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)

    def drop_bucket() -> None:
        for item in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(drop_bucket, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("serve.py", _SERVER)
    s3.put_object(Bucket=bucket, Key="pkg/serve.zip", Body=blob.getvalue())

    role = ctx.unique_name("sim2real-cmdcap-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="package", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/pkg/*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="package"),
                             "NoSuchEntity"))

    made = None
    for attempt in range(8):
        try:
            made = ctl.create_agent_runtime(
                agentRuntimeName="sim2real_cmdcap_" + uuid.uuid4().hex[:12], roleArn=role_arn,
                agentRuntimeArtifact={"codeConfiguration": {
                    "code": {"s3": {"bucket": bucket, "prefix": "pkg/serve.zip"}},
                    "runtime": "PYTHON_3_13", "entryPoint": ["serve.py"]}},
                networkConfiguration={"networkMode": "PUBLIC"},
                protocolConfiguration={"serverProtocol": "HTTP"},
                tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # The new role is refused until it has propagated.
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    rid = made["agentRuntimeId"]

    def drop_runtime() -> None:
        _teardown(lambda: ctl.delete_agent_runtime(agentRuntimeId=rid), "ResourceNotFoundException")()
        stop = time.monotonic() + _RUNTIME_WAIT_S
        while not _gone(lambda: ctl.get_agent_runtime(agentRuntimeId=rid)):
            if time.monotonic() > stop:
                raise AssertionError(f"the runtime was still readable {_RUNTIME_WAIT_S:.0f}s after its delete")
            time.sleep(2)

    ctx.on_cleanup(drop_runtime)
    stop = time.monotonic() + _RUNTIME_WAIT_S
    status = ctl.get_agent_runtime(agentRuntimeId=rid)["status"]
    while status == "CREATING" and time.monotonic() < stop:
        time.sleep(2)
        status = ctl.get_agent_runtime(agentRuntimeId=rid)["status"]
    assert status == "READY", f"the runtime settled as {status!r}, not READY"
    return made["agentRuntimeArn"]


def _emit(agc, arn: str, session: str, size: int):
    """Run a command printing ``size`` bytes; return (stdout bytes, event kinds, last event)."""
    reply = agc.invoke_agent_runtime_command(
        agentRuntimeArn=arn, runtimeSessionId=session, contentType="application/json", accept=_STREAM,
        body={"command": f"/bin/sh -c 'head -c {size} /dev/zero | tr \"\\\\0\" a'", "timeout": 600})
    count, kinds, last = 0, [], None
    for event in reply["stream"]:
        (name, body), = event.items()
        if name != "chunk":
            kinds.append(name)
            last = body
            continue
        (kind, payload), = body.items()
        if not kinds or kinds[-1] != kind:
            kinds.append(kind)
        count += len(payload.get("stdout", ""))
        last = payload
    return count, kinds, last


def _refused(call):
    """The (code, message) a refused ``call()`` ends with; a call that completes raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the command printing {_LARGE} bytes streamed to its end: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A runtime command whose output pushes the streamed response past 100 MiB ends in a
    runtimeClientError naming the 104857600-byte cap, while a 1 MB output streams whole and the
    same session still runs a command to completion afterwards.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-execute-command.html
    """
    agc = ctx.client("bedrock-agentcore")
    arn = _runtime(ctx)
    session = "sim2real-cmdcap-" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
    whole = (_SMALL, ["contentStart", "contentDelta", "contentStop"], {"exitCode": 0, "status": "COMPLETED"})

    before = _emit(agc, arn, session, _SMALL)
    assert before == whole, f"a {_SMALL}-byte output streamed as {before!r}, expected {whole!r}"

    code, message = _refused(lambda: _emit(agc, arn, session, _LARGE))
    found = re.fullmatch(r"Total response size of (\d+) bytes exceeds the maximum allowed size of (\d+) bytes",
                         message)
    assert found, f"the over-cap command ended {code!r} with message {message!r}"
    total = int(found.group(1))
    assert (code, message) == ("runtimeClientError", f"Total response size of {total} bytes exceeds "
                               f"the maximum allowed size of {_CAP} bytes"), (
        f"the over-cap command ended {code!r} {message!r}, expected runtimeClientError naming the "
        f"{_CAP}-byte cap"
    )
    assert _CAP < total <= _LARGE, (
        f"the refusal reports a total of {total} bytes, not past the {_CAP}-byte cap and within "
        f"the {_LARGE} bytes printed"
    )

    after = _emit(agc, arn, session, _SMALL)
    assert after == whole, f"after the refusal a {_SMALL}-byte output streamed as {after!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
