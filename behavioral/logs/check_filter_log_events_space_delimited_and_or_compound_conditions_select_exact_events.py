"""filter-log-events-space-delimited-and-or-compound-conditions-select-exact-events."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-space-delimited-and-or-compound-conditions-select-exact-events"
GROUP = "filter-pattern-delimited"
SERVICES = ["logs"]

# Five space-delimited fields: client, method, path, status, bytes.
_LINES = {
    "get404": "192.0.2.10 GET /index.html 404 1534",
    "get410": "192.0.2.11 GET /old.html 410 220",
    "post403": "192.0.2.12 POST /login 403 98",
    "get200": "192.0.2.13 GET /index.html 200 5120",
    "put500": "192.0.2.14 PUT /upload 500 0",
    "delete404": "192.0.2.15 DELETE /item 404 12",
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises on anything but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _keys(logs, group: str, pattern: str) -> set[str]:
    """The _LINES keys of the events ``pattern`` selects, following nextToken to the end."""
    by_message = {v: k for k, v in _LINES.items()}
    out: set[str] = set()
    kwargs = {"logGroupName": group, "filterPattern": pattern}
    for _ in range(20):
        resp = logs.filter_log_events(**kwargs)
        for e in resp["events"]:
            assert e["message"] in by_message, f"unexpected event {e['message']!r}"
            out.add(by_message[e["message"]])
        token = resp.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token
    raise AssertionError(f"pattern {pattern!r} still returned a nextToken after 20 pages")


@tags("axis:happy-path", "cap:c2", "cap:c7", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a space-delimited filter pattern, || on a field selects events meeting either condition,
    && selects only those meeting both, and the two combine across fields.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/FilterAndPatternSyntax.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-delim-")
    stream = "access"

    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda n=group: logs.delete_log_group(logGroupName=n),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName=stream)

    now = int(time.time() * 1000)
    logs.put_log_events(
        logGroupName=group,
        logStreamName=stream,
        logEvents=[{"timestamp": now + i, "message": m} for i, m in enumerate(_LINES.values())],
    )

    every = set(_LINES)
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(90.0, left - 60.0))
    while True:
        got = _keys(logs, group, "[client, method, path, status, bytes]")
        if got == every:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the five-field pattern selected only {sorted(got)!r}")
        time.sleep(2)

    either = _keys(logs, group, "[client, method, path, status = 404 || status = 410, bytes]")
    assert either == {"get404", "get410", "delete404"}, f"status 404 || 410 selected {sorted(either)!r}"

    both = _keys(logs, group, "[client, method, path, status >= 400 && status < 500, bytes]")
    assert both == {"get404", "get410", "post403", "delete404"}, (
        f"status >= 400 && < 500 selected {sorted(both)!r}"
    )

    excluded = _keys(logs, group, "[client, method != GET && method != POST, path, status, bytes]")
    assert excluded == {"put500", "delete404"}, (
        f"method != GET && != POST selected {sorted(excluded)!r}"
    )

    across = _keys(logs, group, "[client, method = GET, path, status = 404 || status = 410, bytes]")
    assert across == {"get404", "get410"}, f"GET with status 404 || 410 selected {sorted(across)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
