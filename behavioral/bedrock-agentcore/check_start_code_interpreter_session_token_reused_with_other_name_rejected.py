"""start-code-interpreter-session-token-reused-with-other-name-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-code-interpreter-session-token-reused-with-other-name-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore"]

_INTERPRETER = "aws.codeinterpreter.v1"


def _end_session(agc, session_id: str) -> None:
    """Stop a session that is not terminated yet; a session the service no longer knows is gone."""
    try:
        state = agc.get_code_interpreter_session(
            codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id)["status"]
        if state != "TERMINATED":
            agc.stop_code_interpreter_session(codeInterpreterIdentifier=_INTERPRETER, sessionId=session_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _ready_named(agc, names: set[str]) -> dict[str, list[str]]:
    """sessionIds of READY sessions per name in ``names``, read over every page."""
    req = {"codeInterpreterIdentifier": _INTERPRETER, "status": "READY", "maxResults": 100}
    by_name: dict[str, list[str]] = {n: [] for n in names}
    for _ in range(20):
        page = agc.list_code_interpreter_sessions(**req)
        for item in page["items"]:
            if item.get("name") in names:
                by_name[item["name"]].append(item["sessionId"])
        if not page.get("nextToken"):
            return by_name
        req["nextToken"] = page["nextToken"]
    raise AssertionError("listing READY sessions ran past 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A clientToken already spent on one session is refused with ConflictException when sent with
    another session name, and no session under that name starts; the same name with a new token does.
    """
    agc = ctx.client("bedrock-agentcore")
    original = ctx.unique_name("sim2real-ci-orig-")
    renamed = ctx.unique_name("sim2real-ci-alt-")
    token = str(uuid.uuid4())

    made = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, name=original, sessionTimeoutSeconds=900,
        clientToken=token)
    first_id = made["sessionId"]
    ctx.on_cleanup(lambda sid=first_id: _end_session(agc, sid))

    try:
        stray = agc.start_code_interpreter_session(
            codeInterpreterIdentifier=_INTERPRETER, name=renamed, sessionTimeoutSeconds=900,
            clientToken=token)
    except ClientError as exc:
        outcome = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda sid=stray["sessionId"]: _end_session(agc, sid))
        raise AssertionError("a spent clientToken with a different name was accepted and started a session")
    expected = ("ConflictException",
                f"Same client token used with different request parameters for resource id: {first_id}")
    assert outcome == expected, (
        f"reusing the token with another name answered {outcome[0]!r}: {outcome[1]!r}"
    )

    control = agc.start_code_interpreter_session(
        codeInterpreterIdentifier=_INTERPRETER, name=renamed, sessionTimeoutSeconds=900,
        clientToken=str(uuid.uuid4()))
    control_id = control["sessionId"]
    ctx.on_cleanup(lambda sid=control_id: _end_session(agc, sid))
    assert control_id != first_id, "a new token under the other name returned the original session"

    end = time.monotonic() + 60
    while True:
        seen = _ready_named(agc, {original, renamed})
        if seen[renamed] or time.monotonic() > end:
            break
        time.sleep(1.5)
    assert seen == {original: [first_id], renamed: [control_id]}, (
        f"READY sessions per name: original {len(seen[original])}, other {len(seen[renamed])}; "
        "expected one each, the refused request starting none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
