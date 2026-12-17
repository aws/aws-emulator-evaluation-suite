"""list-code-interpreters-next-token-walks-every-custom-interpreter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-code-interpreters-next-token-walks-every-custom-interpreter"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCodeInterpreters at maxResults=1 hands back a nextToken while more interpreters remain,
    and following it visits each of three new custom interpreters exactly once; once one is
    deleted, a fresh walk no longer reaches it but still reaches the other two.
    """
    acc = ctx.client("bedrock-agentcore-control")

    own = []
    for _ in range(3):
        made = acc.create_code_interpreter(
            name=ctx.unique_name("sim2real_cipage_"),
            networkConfiguration={"networkMode": "SANDBOX"},
            tags={"sim2real": CHECK},
        )
        ci_id = made["codeInterpreterId"]
        ctx.on_cleanup(lambda i=ci_id: _delete_interpreter(acc, i))
        own.append(ci_id)
    for ci_id in own:
        status = _await_settled(acc, ci_id)
        assert status == "READY", f"code interpreter {ci_id!r} settled in {status!r}, expected READY"

    pages = _await_walk(acc, set(own))
    first_items, first_token = pages[0]
    assert len(first_items) == 1 and first_token, (
        f"the first maxResults=1 page holds {len(first_items)} item(s) with nextToken {bool(first_token)}; "
        "three interpreters exist, so it must hold one and point onward"
    )
    sizes = [len(items) for items, _ in pages]
    assert max(sizes) <= 1, f"maxResults=1 returned pages of sizes {sizes!r}"
    walked = [i for items, _ in pages for i in items]
    assert len(walked) == len(set(walked)), f"the walk visited an interpreter twice: {walked!r}"
    missing = [i for i in own if i not in walked]
    assert not missing, f"the walk never reached {missing!r} of the three new interpreters"
    assert pages[-1][1] is None, "the walk ended on a page that still carried a nextToken"

    gone = own[0]
    acc.delete_code_interpreter(codeInterpreterId=gone)
    _await_gone(acc, gone)
    after = _await_walk(acc, set(own[1:]), absent=gone)
    rewalked = [i for items, _ in after for i in items]
    assert gone not in rewalked, "a walk after DeleteCodeInterpreter still reached the deleted interpreter"
    assert set(own[1:]) <= set(rewalked), (
        f"a walk after the delete lost a surviving interpreter: {[i for i in own[1:] if i not in rewalked]!r}"
    )


def _walk(acc):
    """[(ids on the page, nextToken or None)] for a full CUSTOM walk at maxResults=1."""
    pages, token = [], None
    for _ in range(40):
        kwargs = {"type": "CUSTOM", "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = acc.list_code_interpreters(**kwargs)
        token = page.get("nextToken")
        pages.append(([s["codeInterpreterId"] for s in page["codeInterpreterSummaries"]], token))
        if not token:
            return pages
    raise AssertionError("ListCodeInterpreters still returned a nextToken after 40 one-item pages")


def _await_walk(acc, wanted, absent=None, budget_s=60.0):
    """Walk until every id in ``wanted`` is listed and ``absent`` is not, or the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = _walk(acc)
        seen = {i for items, _ in pages for i in items}
        if (wanted <= seen and absent not in seen) or time.monotonic() > deadline:
            return pages
        time.sleep(2)


def _await_settled(acc, ci_id, budget_s=180.0):
    """The interpreter's status once it leaves CREATING."""
    deadline = time.monotonic() + budget_s
    while True:
        status = acc.get_code_interpreter(codeInterpreterId=ci_id)["status"]
        if status != "CREATING":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"code interpreter {ci_id!r} still CREATING after {budget_s}s")
        time.sleep(2)


def _await_gone(acc, ci_id, budget_s=120.0):
    """Wait until GetCodeInterpreter answers not-found or DELETED."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = acc.get_code_interpreter(codeInterpreterId=ci_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"code interpreter {ci_id!r} still {status!r} {budget_s}s after its delete")
        time.sleep(2)


def _delete_interpreter(acc, ci_id):
    """Delete the interpreter unless it is already gone, and wait for it to go."""
    try:
        acc.delete_code_interpreter(codeInterpreterId=ci_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _await_gone(acc, ci_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
