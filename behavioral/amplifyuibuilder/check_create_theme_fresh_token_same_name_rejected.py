"""create-theme-fresh-token-same-name-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-theme-fresh-token-same-name-rejected"
GROUP = "idempotency"
SERVICES = ["amplifyuibuilder"]

_ENV = "themeenv"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(Error.Code, Message) of the refusal ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected CreateTheme to be refused, it returned {result!r}")


def _themes(uib, app_id: str, ctx) -> list[tuple[str, str]]:
    """Every (id, name) ListThemes returns for the environment, across all pages."""
    ids: list[tuple[str, str]] = []
    token = None
    while (ctx.time_left() or 900.0) > 30:
        page = uib.list_themes(
            appId=app_id, environmentName=_ENV, **({"nextToken": token} if token else {})
        )
        ids.extend((t["id"], t["name"]) for t in page["entities"])
        token = page.get("nextToken")
        if not token:
            return ids
    raise AssertionError("ListThemes still paging when the budget ran out")


def _until(read, done, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``done`` holds of it; a read after a write may lag."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s} s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateTheme repeated with its client token returns the original theme and makes no second;
    the same body under a fresh token is refused 409 for the taken name and creates nothing.
    """
    amplify = ctx.client("amplify")
    app_id = amplify.create_app(
        name=ctx.unique_name("sim2real-uibthm-"), tags={"sim2real": CHECK}
    )["app"]["appId"]
    ctx.on_cleanup(
        _teardown(lambda a=app_id: amplify.delete_app(appId=a), "NotFoundException")
    )
    assert re.fullmatch(r"d[a-z0-9]{1,19}", app_id), (
        f"CreateApp appId {app_id!r} is not 'd' then lowercase alphanumerics, at most 20"
    )
    uib = ctx.client("amplifyuibuilder")
    theme = {
        "name": re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("Th")),
        "values": [{"key": "tokens", "value": {"children": [
            {"key": "accent", "value": {"value": "#2a6f97"}}]}}],
        "tags": {"sim2real": CHECK},
    }
    token = str(uuid.uuid4())

    original = uib.create_theme(
        appId=app_id, environmentName=_ENV, clientToken=token, themeToCreate=theme
    )["entity"]
    ctx.on_cleanup(
        _teardown(
            lambda t=original["id"]: uib.delete_theme(appId=app_id, environmentName=_ENV, id=t),
            "404",
        )
    )
    assert re.fullmatch(r"t-[A-Za-z0-9]{18}", original["id"]), (
        f"CreateTheme id of length {len(original['id'])} is not 't-' and 18 letters or digits"
    )

    replay = uib.create_theme(
        appId=app_id, environmentName=_ENV, clientToken=token, themeToCreate=theme
    )["entity"]
    if replay["id"] != original["id"]:
        ctx.on_cleanup(
            _teardown(
                lambda t=replay["id"]: uib.delete_theme(appId=app_id, environmentName=_ENV, id=t),
                "404",
            )
        )
    assert replay["id"] == original["id"], "the replayed CreateTheme returned a different theme id"
    assert replay["name"] == theme["name"], f"replayed name {replay['name']!r}"
    assert replay["values"] == theme["values"], f"replayed values {replay['values']!r}"

    def fresh_token_create():
        made = uib.create_theme(
            appId=app_id,
            environmentName=_ENV,
            clientToken=str(uuid.uuid4()),
            themeToCreate=theme,
        )["entity"]
        # An accepted duplicate is still this check's to delete.
        ctx.on_cleanup(
            _teardown(
                lambda t=made["id"]: uib.delete_theme(appId=app_id, environmentName=_ENV, id=t),
                "404",
            )
        )
        return made

    code, message = _refusal(fresh_token_create)
    # The refusal carries no error-type discriminator, so Error.Code is the bare HTTP status.
    assert (code, message) == ("409", "Item name already exists"), (
        f"fresh token with a taken name: got {(code, message)!r}"
    )

    # A duplicate the refused call made could list late: wait for three identical listings.
    reads: list[list[tuple[str, str]]] = []

    def listing() -> list[list[tuple[str, str]]]:
        reads.append(_themes(uib, app_id, ctx))
        return reads[-3:]

    last = _until(
        listing,
        lambda tail: len(tail) == 3
        and tail[0] == tail[1] == tail[2]
        and (original["id"], theme["name"]) in tail[0],
        "ListThemes after the refusal",
    )[-1]
    named = [tid for tid, tname in last if tname == theme["name"]]
    assert named == [original["id"]], (
        f"ListThemes holds {len(named)} theme(s) named like the original after the refusal"
    )
    assert last == [(original["id"], theme["name"])], (
        f"expected only the original theme listed, got {len(last)} entries"
    )
    stored = uib.get_theme(appId=app_id, environmentName=_ENV, id=original["id"])["theme"]
    assert stored["values"] == theme["values"], f"GetTheme values {stored['values']!r}"

    again = uib.create_theme(
        appId=app_id, environmentName=_ENV, clientToken=token, themeToCreate=theme
    )["entity"]
    if again["id"] != original["id"]:
        ctx.on_cleanup(
            _teardown(
                lambda t=again["id"]: uib.delete_theme(appId=app_id, environmentName=_ENV, id=t),
                "404",
            )
        )
    assert again["id"] == original["id"], "the original token no longer replays the theme"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
