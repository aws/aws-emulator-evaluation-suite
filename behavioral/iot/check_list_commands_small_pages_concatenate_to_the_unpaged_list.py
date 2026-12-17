"""list-commands-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-commands-small-pages-concatenate-to-the-unpaged-list"
GROUP = "commands"
SERVICES = ["iot"]

_PAGE_CAP = 40


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire(iot, command_id: str) -> None:
    iot.update_command(commandId=command_id, deprecated=True)
    iot.delete_command(commandId=command_id)


def _pages(iot, size: int | None, **filters) -> list[list[str]]:
    """Every page of ListCommands as a list of command ids, following nextToken to the end."""
    pages: list[list[str]] = []
    kwargs = dict(filters)
    if size is not None:
        kwargs["maxResults"] = size
    while True:
        resp = iot.list_commands(**kwargs)
        pages.append([c["commandId"] for c in resp["commands"]])
        token = resp.get("nextToken")
        if not token:
            return pages
        if len(pages) >= _PAGE_CAP:
            raise AssertionError(f"ListCommands still paging after {_PAGE_CAP} pages")
        kwargs["nextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListCommands paged two at a time returns pages whose concatenation is the unpaged list,
    with no command twice; a parameter-name filter returns exactly the commands that declare it and
    leaves out a command in the same namespace that declares another.
    """
    iot = ctx.client("iot")
    param = ctx.unique_name("sim2real_param_").replace("-", "_")
    own: list[str] = []
    for i in range(5):
        command_id = ctx.unique_name(f"sim2real-cmd{i}-")
        iot.create_command(
            commandId=command_id,
            namespace="AWS-IoT",
            displayName=f"page probe {i}",
            payloadTemplate=json.dumps({"step": i, "mode": "${aws:iot:commandexecution::parameter:" + param + "}"}),
            preprocessor={"awsJsonSubstitution": {"outputFormat": "JSON"}},
            mandatoryParameters=[{"name": param, "defaultValue": {"S": f"value-{i}"}}],
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_teardown(lambda c=command_id: _retire(iot, c), "ResourceNotFoundException"))
        own.append(command_id)

    # A command in the same namespace that declares a different parameter, which the filter excludes.
    other_param = ctx.unique_name("sim2real_other_").replace("-", "_")
    outsider = ctx.unique_name("sim2real-cmdx-")
    iot.create_command(
        commandId=outsider,
        namespace="AWS-IoT",
        displayName="page probe outsider",
        payloadTemplate=json.dumps({"mode": "${aws:iot:commandexecution::parameter:" + other_param + "}"}),
        preprocessor={"awsJsonSubstitution": {"outputFormat": "JSON"}},
        mandatoryParameters=[{"name": other_param, "defaultValue": {"S": "elsewhere"}}],
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: _retire(iot, outsider), "ResourceNotFoundException"))

    filters = {"namespace": "AWS-IoT", "commandParameterName": param}
    deadline = time.monotonic() + 60
    while True:
        whole = [c for page in _pages(iot, None, **filters) for c in page]
        theirs = [c for page in _pages(iot, None, namespace="AWS-IoT", commandParameterName=other_param)
                  for c in page]
        if set(own) <= set(whole) and outsider in theirs:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the unpaged lists never held all {len(own)} commands and the outsider: {whole!r}, {theirs!r}"
            )
        time.sleep(2)

    paged = _pages(iot, 2, **filters)
    flat = [c for page in paged for c in page]
    assert all(len(page) <= 2 for page in paged), f"a page exceeded maxResults=2: {paged!r}"
    assert len(paged) >= 3, f"five commands at two per page came back in {len(paged)} page(s): {paged!r}"
    assert len(flat) == len(set(flat)), f"a command appeared on two pages: {paged!r}"
    assert flat == whole, f"the concatenated pages {flat!r} differ from the unpaged list {whole!r}"
    assert theirs == [outsider], f"the filter on the outsider's parameter returned {theirs!r}"
    assert outsider not in whole and outsider not in flat, (
        "a command that does not declare the filtered parameter was listed under it"
    )
    # The parameter name is unique to this check, so the filtered list is exactly its commands.
    assert sorted(flat) == sorted(own), (
        f"the paged, parameter-filtered list holds {sorted(flat)!r}, expected {sorted(own)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
