"""opsitem-severity-outside-one-to-four-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'opsitem-severity-outside-one-to-four-rejected'
GROUP = 'opscenter'
SERVICES = ['ssm']

# A Severity that fits the 64-character length bound but is not a number from 1 to 4.
_LONG_WORD = "critical-" + "x" * 55
_HEAD = (
    "Severity should be a number from 1 to 4. (Service: AmazonSSM; Status Code: 400; "
    "Error Code: OpsItemInvalidParameterException; Request ID: "
)
_TAIL = "; Proxy: null)"


def _time_left(ctx) -> float:
    """Seconds left in the run; 180.0 outside a runner's budget."""
    left = ctx.time_left()
    return 180.0 if left is None else left


def _refusal(fn) -> tuple[str, str, list]:
    """(code, message, ParameterNames) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response.get("ParameterNames", [])
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_severity_refusal(label: str, got: tuple[str, str, list]) -> None:
    code, msg, params = got
    assert code == "OpsItemInvalidParameterException", f"{label}: code was {code!r}"
    assert msg.startswith(_HEAD) and msg.endswith(_TAIL), f"{label}: message was {msg!r}"
    assert params == ["Severity"], f"{label}: ParameterNames was {params!r}"


def _titles_matching(ssm, token: str) -> set[str]:
    filters = [{"Key": "Title", "Values": [token], "Operator": "Contains"}]
    found: set[str] = set()
    for page in ssm.get_paginator("describe_ops_items").paginate(OpsItemFilters=filters):
        found.update(s["Title"] for s in page["OpsItemSummaries"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """OpsCenter accepts only a Severity from 1 to 4: 0, 5 and a 64-character word are refused on
    create and on update, no OpsItem is made for a refused create, and an update leaves it unchanged.
    """
    ssm = ctx.client("ssm")
    prefix = ctx.unique_name("sim2real-behav-sev-")

    def create(suffix: str, severity: str) -> dict:
        return ssm.create_ops_item(
            Title=f"{prefix}-{suffix}", Source="sim2real-behav",
            Description="An OpsItem whose severity is graded.", Severity=severity,
        )

    ids = {}
    for sev in ("1", "4"):
        item_id = create(f"ok{sev}", sev)["OpsItemId"]
        ctx.on_cleanup(_teardown(lambda i=item_id: ssm.delete_ops_item(OpsItemId=i),
                                 "OpsItemNotFoundException"))
        ids[sev] = item_id

    for sev in ("1", "4"):
        stored = ssm.get_ops_item(OpsItemId=ids[sev])["OpsItem"]
        assert stored["Severity"] == sev, f"severity {sev!r} read back as {stored['Severity']!r}"

    for label, sev in (("zero", "0"), ("five", "5"), ("word", _LONG_WORD)):
        _assert_severity_refusal(f"create with {label}", _refusal(lambda s=sev, n=label: create(n, s)))

    _assert_severity_refusal(
        "update to five",
        _refusal(lambda: ssm.update_ops_item(OpsItemId=ids["4"], Severity="5")),
    )
    after = ssm.get_ops_item(OpsItemId=ids["4"])["OpsItem"]
    assert after["Severity"] == "4", f"a refused update changed severity to {after['Severity']!r}"

    ssm.update_ops_item(OpsItemId=ids["4"], Severity="2")
    moved = ssm.get_ops_item(OpsItemId=ids["4"])["OpsItem"]
    assert moved["Severity"] == "2", f"an accepted update left severity {moved['Severity']!r}"

    # The listing is indexed after the write, so poll until both accepted OpsItems appear.
    # A Title filter value holds 4 to 20 characters: filter on the name's random suffix.
    token = prefix.rsplit("-", 1)[-1]
    want = {f"{prefix}-ok1", f"{prefix}-ok4"}
    deadline = time.monotonic() + max(10.0, min(120.0, _time_left(ctx) - 60.0))
    titles = _titles_matching(ssm, token)
    while not want <= titles and time.monotonic() < deadline:
        time.sleep(2)
        titles = _titles_matching(ssm, token)
    assert titles == want, f"OpsItems listed under the run's titles were {sorted(titles)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
