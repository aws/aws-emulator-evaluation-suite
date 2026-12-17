"""create-code-interpreter-client-token-replay-has-no-second-effect."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-code-interpreter-client-token-replay-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore-control"]


def _status_of(acc, ci_id):
    try:
        return acc.get_code_interpreter(codeInterpreterId=ci_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await(read, done, what, budget_s=240.0):
    """Poll ``read`` until ``done`` holds; fail naming the last value after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _delete_when_settled(acc, ci_id):
    """Delete after CREATING ends, then wait for DELETED or not-found."""
    _await(lambda: _status_of(acc, ci_id), lambda s: s != "CREATING", "interpreter settled", 15.0)
    try:
        acc.delete_code_interpreter(codeInterpreterId=ci_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await(lambda: _status_of(acc, ci_id), lambda s: s in (None, "DELETED"), "interpreter deleted", 40.0)


def _ids_named(acc, name):
    """Ids of every CUSTOM interpreter listed under ``name`` that is not DELETED."""
    ids, token = set(), None
    for _ in range(50):
        kwargs = {"type": "CUSTOM", "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = acc.list_code_interpreters(**kwargs)
        ids.update(i["codeInterpreterId"] for i in page["codeInterpreterSummaries"]
                   if i.get("name") == name and i["status"] != "DELETED")
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListCodeInterpreters kept returning a nextToken after 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateCodeInterpreter sent again with the same clientToken and parameters answers with the
    first call's id, ARN and createdAt, and the account still lists one interpreter by that name.
    """
    acc = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2real_ciidem_").replace("-", "_")[:48]
    token = f"sim2real{uuid.uuid4().hex}"
    request = {
        "name": name,
        "description": "notebook cell runner",
        "networkConfiguration": {"networkMode": "SANDBOX"},
        "clientToken": token,
        "tags": {"sim2real": CHECK},
    }

    first = acc.create_code_interpreter(**request)
    ci_id = first["codeInterpreterId"]
    ctx.on_cleanup(lambda: _delete_when_settled(acc, ci_id))

    again = acc.create_code_interpreter(**request)
    ctx.on_cleanup(lambda other=again["codeInterpreterId"]: other != ci_id and _delete_when_settled(acc, other))
    for field in ("codeInterpreterId", "codeInterpreterArn", "createdAt"):
        assert again[field] == first[field], (
            f"the replay answered {field}={again[field]!r}, the first call {first[field]!r}"
        )

    ready = _await(lambda: acc.get_code_interpreter(codeInterpreterId=ci_id),
                   lambda r: r["status"] != "CREATING", "interpreter out of CREATING")
    assert ready["status"] == "READY", f"the interpreter settled in {ready['status']!r}, expected 'READY'"
    assert ready["createdAt"] == first["createdAt"], (
        f"GetCodeInterpreter createdAt {ready['createdAt']!r} differs from the create's {first['createdAt']!r}"
    )

    late = acc.create_code_interpreter(**request)
    ctx.on_cleanup(lambda other=late["codeInterpreterId"]: other != ci_id and _delete_when_settled(acc, other))
    assert (late["codeInterpreterId"], late["createdAt"]) == (ci_id, first["createdAt"]), (
        f"a replay after READY answered id/createdAt {late['codeInterpreterId']!r}/{late['createdAt']!r}"
    )
    assert late["status"] == "READY", f"a replay after READY reports status {late['status']!r}"

    ids = _await(lambda: _ids_named(acc, name), lambda s: ci_id in s, "interpreter listed")
    assert ids == {ci_id}, f"{len(ids)} live CUSTOM interpreters carry the check's name, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
