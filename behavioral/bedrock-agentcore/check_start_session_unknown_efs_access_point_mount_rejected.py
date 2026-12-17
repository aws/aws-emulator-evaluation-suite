"""start-session-unknown-efs-access-point-mount-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-session-unknown-efs-access-point-mount-rejected"
GROUP = "filesystem"
SERVICES = ["bedrock-agentcore"]

# The AWS-managed interpreter, available in every account without a create.
_TOOL = "aws.codeinterpreter.v1"


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the session start was expected to be refused, got session {out.get('sessionId')!r}")


def _stop(agc, session_id: str) -> None:
    try:
        agc.stop_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ready_names(agc, names: set) -> set:
    seen: set = set()
    token = None
    for _ in range(20):
        req = {"codeInterpreterIdentifier": _TOOL, "status": "READY", "maxResults": 50}
        if token:
            req["nextToken"] = token
        page = agc.list_code_interpreter_sessions(**req)
        seen |= {item.get("name") for item in page["items"]} & names
        token = page.get("nextToken")
        if not token:
            break
    return seen


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """On the managed interpreter, a start naming a never-created EFS file system and access point is
    refused with the resource-not-found mount message and lists no session; one without mounts starts.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/code-interpreter-filesystem-configurations.html
    """
    agc = ctx.client("bedrock-agentcore")
    fs_id = "fs-" + uuid.uuid4().hex[:17]
    ap_id = "fsap-" + uuid.uuid4().hex[:17]
    mounts = [{
        "efsConfiguration": {
            "fileSystemArn": f"arn:aws:elasticfilesystem:{ctx.region}:{ctx.account}:file-system/{fs_id}",
            "accessPointArn": f"arn:aws:elasticfilesystem:{ctx.region}:{ctx.account}:access-point/{ap_id}",
            "mountPath": "/mnt/data",
        }
    }]

    def start(name, **extra):
        return agc.start_code_interpreter_session(
            codeInterpreterIdentifier=_TOOL, name=name, sessionTimeoutSeconds=300, **extra
        )

    ok_name = ctx.unique_name("sim2real-ci-nomount-")
    ok_id = start(ok_name)["sessionId"]
    ctx.on_cleanup(lambda s=ok_id: _stop(agc, s))
    assert re.fullmatch(r"[0-9a-zA-Z]{1,40}", ok_id), f"the started session id has shape len={len(ok_id)}"

    bad_name = ctx.unique_name("sim2real-ci-mount-")
    answer = _refusal(lambda: start(bad_name, filesystemConfigurations=mounts))
    assert answer == (
        "ValidationException",
        '"EFS mount failed: resource not found. Verify the file system and access point exist. '
        'For troubleshooting, see https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/'
        'runtime-troubleshooting.html"',
    ), f"a mount of a never-created access point answered {answer!r}"

    listed = _ready_names(agc, {ok_name, bad_name})
    for _ in range(10):
        if ok_name in listed:
            break
        time.sleep(2)
        listed = _ready_names(agc, {ok_name, bad_name})
    assert listed == {ok_name}, f"READY sessions carry names {sorted(listed)!r}; expected only the control"

    got = agc.get_code_interpreter_session(codeInterpreterIdentifier=_TOOL, sessionId=ok_id)
    assert got["status"] == "READY", f"the control session reads back as {got['status']!r}"
    assert not got.get("filesystemConfigurations"), (
        f"the control session reports file systems {got.get('filesystemConfigurations')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
