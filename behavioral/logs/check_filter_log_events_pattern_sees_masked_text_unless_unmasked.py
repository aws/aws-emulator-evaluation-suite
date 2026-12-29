"""filter-log-events-pattern-sees-masked-text-unless-unmasked."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-pattern-sees-masked-text-unless-unmasked"
GROUP = "data-protection"
SERVICES = ["logs"]

_IDENTIFIER = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"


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


def _document(name: str) -> str:
    statements = [
        {"Sid": "audit-mail", "DataIdentifier": [_IDENTIFIER],
         "Operation": {"Audit": {"FindingsDestination": {}}}},
        {"Sid": "mask-mail", "DataIdentifier": [_IDENTIFIER],
         "Operation": {"Deidentify": {"MaskConfig": {}}}},
    ]
    return json.dumps({"Name": name, "Version": "2021-06-01", "Statement": statements})


def _search(logs, group: str, pattern: str, unmask: bool) -> list[str]:
    """Messages FilterLogEvents selects with ``pattern``, read to the last page."""
    found: list[str] = []
    request = {"logGroupName": group, "filterPattern": pattern, "unmask": unmask}
    while True:
        page = logs.filter_log_events(**request)
        found.extend(e["message"] for e in page["events"])
        if not page.get("nextToken"):
            return found
        request["nextToken"] = page["nextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a log group that masks email addresses, a FilterLogEvents pattern is matched against
    the masked text, and against the original text only when unmask is true.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/mask-sensitive-log-data.html
    """
    logs = ctx.client("logs")
    group = ctx.unique_name("sim2real-behav-lg-maskmatch-")
    stream = "tickets"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException")
    )
    logs.create_log_stream(logGroupName=group, logStreamName=stream)
    logs.put_data_protection_policy(
        logGroupIdentifier=group, policyDocument=_document(ctx.unique_name("sim2real-mask-"))
    )
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_data_protection_policy(logGroupIdentifier=group),
                  "ResourceNotFoundException")
    )

    # Masking applies at ingest once the policy is live there: send numbered tickets until one
    # is stored with its address hidden, then grade that ticket.
    limit = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 600.0) - 120.0))
    n = 0
    while True:
        n += 1
        ticket = f"ticket-{n:03d}"
        local = f"quill{n:03d}"
        original = f"{ticket} contact {local}.owner@example.org done"
        logs.put_log_events(
            logGroupName=group,
            logStreamName=stream,
            logEvents=[{"timestamp": int(time.time() * 1000), "message": original}],
        )
        wait_until = time.monotonic() + 20.0
        while True:
            stored = _search(logs, group, f'"{ticket}"', unmask=False)
            if stored or time.monotonic() >= wait_until:
                break
            time.sleep(2.0)
        if stored and local not in stored[0]:
            break
        if time.monotonic() > limit:
            raise AssertionError(f"no ticket was stored masked in time; last read {stored!r}")
        time.sleep(2.0)

    masked = stored[0]
    assert "*" in masked and masked.startswith(f"{ticket} contact ") and masked.endswith(" done"), (
        f"the stored ticket should keep its text around a masked address, got {masked!r}"
    )

    by_local = _search(logs, group, f'"{local}"', unmask=False)
    assert by_local == [], (
        f"a term from the masked address matched without unmask: {by_local!r}"
    )
    by_local_unmasked = _search(logs, group, f'"{local}"', unmask=True)
    assert by_local_unmasked == [original], (
        f"with unmask=true the address term should select {[original]!r}, got {by_local_unmasked!r}"
    )

    by_ticket = _search(logs, group, f'"{ticket}"', unmask=True)
    assert by_ticket == [original], (
        f"unmask=true should return the ticket unmasked, got {by_ticket!r}"
    )

    stars = f'"{ticket} contact ***"'
    by_stars = _search(logs, group, stars, unmask=False)
    assert by_stars == [masked], f"{stars} should select the masked ticket, got {by_stars!r}"
    by_stars_unmasked = _search(logs, group, stars, unmask=True)
    assert by_stars_unmasked == [], (
        f"with unmask=true the masked text is no longer what is matched, yet {stars} selected "
        f"{by_stars_unmasked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
