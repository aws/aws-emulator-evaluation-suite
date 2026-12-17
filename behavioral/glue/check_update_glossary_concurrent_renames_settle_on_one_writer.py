"""update-glossary-concurrent-renames-settle-on-one-writer."""
from __future__ import annotations

import re
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-glossary-concurrent-renames-settle-on-one-writer"
GROUP = "business-context"
SERVICES = ["glue"]

_WRITERS = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _attempt(glue, glossary_id: str, name: str, description: str):
    """One writer's UpdateGlossary: ('ok', response) or ('err', (code, message))."""
    try:
        return "ok", glue.update_glossary(Identifier=glossary_id, Name=name, Description=description)
    except ClientError as exc:
        return "err", (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))


def _listed_until(ctx, glue, glossary_id: str, want: str) -> tuple[list[str], set[str]]:
    """ListGlossaries' names for ``glossary_id`` and every name it lists, re-read until the first is ``[want]``."""
    deadline = time.monotonic() + max(20.0, min(60.0, (ctx.time_left() or 60.0) - 30.0))
    while True:
        mine, every, token = [], set(), None
        while True:
            page = glue.list_glossaries(**({"NextToken": token} if token else {}))
            for item in page.get("Items", []):
                every.add(item["Name"])
                if item["Id"] == glossary_id:
                    mine.append(item["Name"])
            token = page.get("NextToken")
            if not token:
                break
        if mine == [want] or time.monotonic() > deadline:
            return mine, every
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Concurrent UpdateGlossary calls renaming one glossary leave it holding the name and
    description of a single successful writer; a refused writer changes nothing.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateGlossary.html
    """
    glue = ctx.client("glue")
    base = ctx.unique_name("sim2real-gloss-race-")
    created = glue.create_glossary(Name=base, Description="starting description")
    glossary_id = created["Id"]
    assert re.fullmatch(r"[a-z0-9]{1,36}", glossary_id), (
        f"CreateGlossary returned an Id of {len(glossary_id)} characters outside [a-z0-9]{{1,36}}"
    )
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_glossary(Identifier=glossary_id), "EntityNotFoundException")
    )

    plans = [(f"{base}-w{i}", f"description from writer {i}") for i in range(_WRITERS)]
    # One request per writer, so an SDK retry never re-sends a write that already landed.
    racer = ctx.client("glue", config=Config(retries={"mode": "standard", "max_attempts": 1}))
    with ThreadPoolExecutor(max_workers=_WRITERS) as pool:
        results = list(pool.map(lambda p: _attempt(racer, glossary_id, *p), plans))

    winners = {plan for plan, (kind, _) in zip(plans, results) if kind == "ok"}
    assert winners, f"no concurrent UpdateGlossary succeeded; refusals were {[d for _, d in results]!r}"
    refused = [plan for plan, (kind, _) in zip(plans, results) if kind == "err"]
    for (name, _), (kind, detail) in zip(plans, results):
        if kind == "ok":
            continue
        code, message = detail
        if code == "AlreadyExistsException":
            # A racing rename can be refused against the name it is itself claiming.
            assert message.startswith("A glossary with name '") and message.endswith("' already exists."), (
                f"a refused writer's AlreadyExistsException said {message!r}"
            )
            assert f"'{name}'" in message, (
                f"a refused writer's AlreadyExistsException names another glossary: {message!r}"
            )
        else:
            # AWS sends this conflict with an empty JSON object as its message.
            assert (code, message) == ("ConcurrentModificationException", "{}"), (
                f"a refused concurrent writer answered {(code, message)!r}"
            )
    for plan, (kind, out) in zip(plans, results):
        if kind == "ok":
            assert (out["Id"], out["Name"], out["Description"]) == (glossary_id, *plan), (
                f"a successful writer's response echoed {(out.get('Name'), out.get('Description'))!r}"
            )

    deadline = time.monotonic() + max(20.0, min(60.0, (ctx.time_left() or 60.0) - 30.0))
    while True:
        got = glue.get_glossary(Identifier=glossary_id)
        final = (got["Name"], got["Description"])
        if final in winners or time.monotonic() > deadline:
            break
        time.sleep(1.0)
    assert final in winners, (
        f"GetGlossary settled on {final!r}, which no single successful writer sent; "
        f"{len(winners)} of {_WRITERS} writers succeeded"
    )
    assert final not in refused, f"GetGlossary settled on {final!r}, which a refused writer sent"

    named, every = _listed_until(ctx, glue, glossary_id, final[0])
    assert named == [final[0]], f"ListGlossaries shows the glossary under {named!r}, expected [{final[0]!r}]"
    leaked = sorted(name for name, _ in refused if name in every)
    assert not leaked, f"ListGlossaries lists names only refused writers sent: {leaked!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
