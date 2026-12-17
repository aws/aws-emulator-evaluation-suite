"""delete-code-interpreter-client-token-replay-returns-first-result."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-code-interpreter-client-token-replay-returns-first-result"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _token() -> str:
    """A fresh idempotency token inside the 33-256 character bound."""
    return f"del{uuid.uuid4().hex}{uuid.uuid4().hex}"


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    if left is None:
        return ceiling
    return max(15.0, min(ceiling, left - 60.0))


def _not_found(fn, ci_id: str) -> None:
    """Assert ``fn`` is refused as not found, naming the interpreter between the fixed message parts."""
    try:
        got = fn()
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        assert code == "ResourceNotFoundException", f"expected not found, got {code!r}: {message!r}"
        assert message.startswith("Code interpreter with ID ") and message.endswith(" does not exist"), (
            f"the not-found message is {message!r}"
        )
        assert message[len("Code interpreter with ID "):-len(" does not exist")] == ci_id, (
            f"the not-found message {message!r} names another interpreter"
        )
        return
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _status_or_gone(bac, ci_id: str):
    """The interpreter's status, or None once a read reports it not found."""
    try:
        return bac.get_code_interpreter(codeInterpreterId=ci_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await(ctx, bac, ci_id: str, done, what: str):
    stop = time.monotonic() + _budget(ctx, 180.0)
    while True:
        status = _status_or_gone(bac, ci_id)
        if done(status):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"code interpreter never became {what}; last status {status!r}")
        time.sleep(2)


def _remove(bac, ci_id: str) -> None:
    """Teardown: delete unless already gone, then wait until a read reports not found."""
    stop = time.monotonic() + 150.0
    sent = False
    pause = 2.0
    while True:
        status = _status_or_gone(bac, ci_id)
        if status is None or status == "DELETED":
            return
        if not sent and status in ("READY", "CREATE_FAILED", "DELETE_FAILED"):
            try:
                bac.delete_code_interpreter(codeInterpreterId=ci_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            sent = True
        if time.monotonic() > stop:
            raise AssertionError(f"code interpreter still {status!r} after the delete wait")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A DeleteCodeInterpreter replayed with its client token, before and after the interpreter is gone,
    returns the first call's result; the same delete under a fresh token is refused as not found.
    """
    bac = ctx.client("bedrock-agentcore-control")
    name = "".join(c for c in ctx.unique_name("sim2realcidel") if c.isalnum() or c == "_")[:40]

    made = bac.create_code_interpreter(
        name=name, networkConfiguration={"networkMode": "SANDBOX"}, tags={"sim2real": CHECK}
    )
    ci_id = made["codeInterpreterId"]
    ctx.on_cleanup(lambda cid=ci_id: _remove(bac, cid))
    assert re.fullmatch(rf"{re.escape(name)}-[a-zA-Z0-9]{{10}}", ci_id), (
        f"CreateCodeInterpreter returned id {ci_id!r}, expected the name, a hyphen and 10 characters"
    )
    ready = _await(ctx, bac, ci_id, lambda s: s in ("READY", "CREATE_FAILED"), "READY")
    assert ready == "READY", f"code interpreter settled in {ready!r}, expected 'READY'"

    token = _token()
    first = bac.delete_code_interpreter(codeInterpreterId=ci_id, clientToken=token)
    assert first["codeInterpreterId"] == ci_id, "DeleteCodeInterpreter answered for another interpreter"
    replay = bac.delete_code_interpreter(codeInterpreterId=ci_id, clientToken=token)
    assert (replay["codeInterpreterId"], replay["status"]) == (ci_id, first["status"]), (
        f"an immediate replay returned status {replay['status']!r}, the first delete {first['status']!r}"
    )

    _await(ctx, bac, ci_id, lambda s: s is None or s == "DELETED", "gone")

    late = bac.delete_code_interpreter(codeInterpreterId=ci_id, clientToken=token)
    assert (late["codeInterpreterId"], late["status"]) == (ci_id, first["status"]), (
        f"a replay after the interpreter was gone returned status {late['status']!r}, "
        f"the first delete {first['status']!r}"
    )

    _not_found(lambda: bac.delete_code_interpreter(codeInterpreterId=ci_id, clientToken=_token()), ci_id)
    _not_found(lambda: bac.get_code_interpreter(codeInterpreterId=ci_id), ci_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
