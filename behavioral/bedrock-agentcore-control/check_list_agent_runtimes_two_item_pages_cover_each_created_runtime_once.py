"""list-agent-runtimes-two-item-pages-cover-each-created-runtime-once."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-agent-runtimes-two-item-pages-cover-each-created-runtime-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_ENTRY = "app.py"
# A standard-library HTTP agent on the runtime's default port: /ping for health, POST /invocations.
_SOURCE = """\
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Agent(BaseHTTPRequestHandler):
    def _reply(self, body):
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._reply({"status": "Healthy"})

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        self._reply({"echo": self.rfile.read(size).decode()})


ThreadingHTTPServer(("0.0.0.0", 8080), Agent).serve_forever()
"""


def _gone_or(fn, code: str) -> None:
    """Run a delete; only the resource's own not-found ``code`` means it was already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _code_bucket(ctx) -> tuple[str, str]:
    """A private bucket holding a one-file Python package; returns (bucket, key)."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-rtpage-")
    # A LocationConstraint is accepted only outside us-east-1.
    extra = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(lambda: _gone_or(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(_ENTRY, _SOURCE)
    key = "pkg/agent.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=blob.getvalue())
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key=key))
    return bucket, key


def _runtime_role(ctx, bucket: str) -> str:
    """An execution role that may read the package and write the runtime's own logs."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-rtpage-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    perms = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/bedrock-agentcore/*",
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="runtime", PolicyDocument=json.dumps(perms))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName="runtime"))
    return arn


def _wait_status(read, label: str, budget_s: float = 300.0) -> dict:
    """Read until the status leaves CREATING/UPDATING; returns the last read."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        got = read()
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still {got['status']!r} after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _wait_gone(read, label: str, budget_s: float = 300.0) -> None:
    """Read until ResourceNotFoundException; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            status = read()["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} still present ({status!r}) after {budget_s:.0f} s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_runtime(bac, runtime_id: str) -> None:
    """Delete the runtime once it is settled, then wait until it no longer reads."""
    try:
        _wait_status(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id), "runtime")
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    bac.delete_agent_runtime(agentRuntimeId=runtime_id)
    _wait_gone(lambda: bac.get_agent_runtime(agentRuntimeId=runtime_id), "runtime")


def _reap_runtime_logs(logs, runtime_id: str) -> None:
    """Delete the log groups the runtime's endpoints write under its own id."""
    prefix = f"/aws/bedrock-agentcore/runtimes/{runtime_id}-"
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
        for group in page["logGroups"]:
            _gone_or(lambda g=group["logGroupName"]: logs.delete_log_group(logGroupName=g),
                     "ResourceNotFoundException")


def _create_runtime(bac, kwargs: dict) -> dict:
    """CreateAgentRuntime, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return bac.create_agent_runtime(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            retryable = err["Code"] in ("AccessDeniedException", "ValidationException") and (
                "role" in err.get("Message", "").lower()
            )
            if not retryable or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreateAgentRuntime retries exhausted")


_PAGE = 2
_PAGE_CAP = 60


def _walk(bac, page_size: int | None) -> list[list[str]]:
    """Every page of ListAgentRuntimes as a list of runtime ids, following nextToken to the end."""
    pages: list[list[str]] = []
    token = None
    while True:
        kwargs = {}
        if page_size is not None:
            kwargs["maxResults"] = page_size
        if token:
            kwargs["nextToken"] = token
        resp = bac.list_agent_runtimes(**kwargs)
        pages.append([r["agentRuntimeId"] for r in resp["agentRuntimes"]])
        token = resp.get("nextToken")
        if not token:
            return pages
        if len(pages) >= _PAGE_CAP:
            raise AssertionError(f"ListAgentRuntimes still issued a nextToken after {_PAGE_CAP} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAgentRuntimes walked two items at a time returns each created runtime exactly once, no
    page exceeds maxResults, and the paged walk holds the same own runtimes as a default walk.
    """
    bac = ctx.client("bedrock-agentcore-control")
    logs = ctx.client("logs")
    bucket, key = _code_bucket(ctx)
    role_arn = _runtime_role(ctx, bucket)

    own: list[str] = []
    for label in ("north", "south", "east"):
        runtime = _create_runtime(bac, {
            "agentRuntimeName": ctx.unique_name(f"sim2real_rtpage_{label}_").replace("-", "_"),
            "agentRuntimeArtifact": {"codeConfiguration": {
                "code": {"s3": {"bucket": bucket, "prefix": key}},
                "runtime": "PYTHON_3_12",
                "entryPoint": [_ENTRY],
            }},
            "roleArn": role_arn,
            "networkConfiguration": {"networkMode": "PUBLIC"},
            "tags": {"sim2real": CHECK},
        })
        runtime_id = runtime["agentRuntimeId"]
        ctx.on_cleanup(lambda rid=runtime_id: _reap_runtime_logs(logs, rid))
        ctx.on_cleanup(lambda rid=runtime_id: _drop_runtime(bac, rid))
        assert re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,99}-[a-zA-Z0-9]{10}", runtime_id), (
            f"agentRuntimeId has an unexpected shape ({len(runtime_id)} characters)"
        )
        assert runtime["agentRuntimeArn"] == (
            f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:runtime/{runtime_id}"
        ), "agentRuntimeArn is not runtime/<agentRuntimeId> in this account and Region"
        settled = _wait_status(lambda rid=runtime_id: bac.get_agent_runtime(agentRuntimeId=rid), "runtime")
        assert settled["status"] == "READY", (
            f"runtime ended {settled['status']!r}: {settled.get('failureReason')!r}"
        )
        own.append(runtime_id)
    wanted = set(own)

    deadline = time.monotonic() + 120.0
    while True:
        default_ids = [i for page in _walk(bac, None) for i in page]
        if wanted <= set(default_ids):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(wanted - set(default_ids))} created runtime(s) never listed")
        time.sleep(2.0)

    paged = _walk(bac, _PAGE)
    oversized = [len(p) for p in paged if len(p) > _PAGE]
    assert not oversized, f"pages longer than maxResults={_PAGE}: sizes {oversized!r}"
    flat = [i for page in paged for i in page]
    repeated = sorted({i for i in flat if flat.count(i) > 1})
    assert not repeated, f"runtime ids listed on more than one page: {repeated!r}"
    seen_own = sorted(i for i in flat if i in wanted)
    assert seen_own == sorted(own), (
        f"the paged walk listed {len(seen_own)} own runtime(s), expected each of the {len(own)} once"
    )
    assert len(paged) >= 2, (
        f"three own runtimes fit on {len(paged)} page(s) of maxResults={_PAGE}; nextToken was never issued"
    )
    assert {i for i in default_ids if i in wanted} == set(seen_own), (
        "the default walk and the two-item walk disagree on which own runtimes exist"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
