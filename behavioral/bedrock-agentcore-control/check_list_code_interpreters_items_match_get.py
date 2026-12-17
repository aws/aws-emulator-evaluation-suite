"""list-code-interpreters-items-match-get."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-interpreters-items-match-get"
GROUP = "relation"
SERVICES = ["bedrock-agentcore-control"]

_FIELDS = (
    "codeInterpreterArn", "codeInterpreterId", "createdAt", "description",
    "lastUpdatedAt", "name", "status",
)


def _interpreter_status(acc, ci_id):
    try:
        return acc.get_code_interpreter(codeInterpreterId=ci_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _until(read, done, what, budget_s=240.0):
    """Read until ``done(value)``; raise with the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _drop_interpreter(acc, ci_id):
    """Delete once the interpreter has left CREATING, then wait until it is DELETED or gone."""
    _until(lambda: _interpreter_status(acc, ci_id), lambda s: s != "CREATING", "interpreter settled", 15.0)
    try:
        acc.delete_code_interpreter(codeInterpreterId=ci_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _interpreter_status(acc, ci_id), lambda s: s in (None, "DELETED"), "interpreter deleted", 40.0)


def _custom_listed(acc):
    """Every CUSTOM interpreter ListCodeInterpreters returns, followed page by page, by id."""
    found, token = {}, None
    for _ in range(50):
        kwargs = {"type": "CUSTOM", "maxResults": 10}
        if token:
            kwargs["nextToken"] = token
        page = acc.list_code_interpreters(**kwargs)
        for item in page["codeInterpreterSummaries"]:
            found[item["codeInterpreterId"]] = item
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError("ListCodeInterpreters kept returning a nextToken after 50 pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Once a custom code interpreter is READY, its ListCodeInterpreters item carries the same ARN,
    id, name, description, status, createdAt and lastUpdatedAt as GetCodeInterpreter returns.
    """
    acc = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("sim2real_cirel_").replace("-", "_")[:48]

    created = acc.create_code_interpreter(
        name=name, description="sandboxed data cleanup",
        networkConfiguration={"networkMode": "SANDBOX"}, tags={"sim2real": CHECK},
    )
    ci_id = created["codeInterpreterId"]
    ctx.on_cleanup(lambda: _drop_interpreter(acc, ci_id))

    full = _until(lambda: acc.get_code_interpreter(codeInterpreterId=ci_id),
                  lambda r: r["status"] != "CREATING", "interpreter out of CREATING")
    assert full["status"] == "READY", f"the interpreter settled in {full['status']!r}, expected 'READY'"
    assert (full["name"], full["description"]) == (name, "sandboxed data cleanup"), (
        f"GetCodeInterpreter reports name/description {full['name']!r}/{full.get('description')!r}"
    )
    for field in ("createdAt", "lastUpdatedAt"):
        assert full.get(field), f"GetCodeInterpreter carries no {field}"
    assert full["codeInterpreterId"] == ci_id, (
        f"GetCodeInterpreter id {full['codeInterpreterId']!r} differs from the create's {ci_id!r}"
    )
    assert full["codeInterpreterArn"] == created["codeInterpreterArn"], (
        f"GetCodeInterpreter ARN {full['codeInterpreterArn']!r} differs from the create's "
        f"{created['codeInterpreterArn']!r}"
    )

    listed = _until(lambda: _custom_listed(acc),
                    lambda f: f.get(ci_id, {}).get("status") == "READY", "interpreter listed READY")
    item = listed[ci_id]
    for field in _FIELDS:
        assert item.get(field) == full.get(field), (
            f"list item {field}={item.get(field)!r} but GetCodeInterpreter {field}={full.get(field)!r}"
        )
    named = [i for i in listed.values() if i.get("name") == name]
    assert len(named) == 1, f"{len(named)} CUSTOM interpreters are listed under the check's own name"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
