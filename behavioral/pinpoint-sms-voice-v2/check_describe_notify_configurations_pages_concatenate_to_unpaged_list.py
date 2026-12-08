"""describe-notify-configurations-pages-concatenate-to-unpaged-list."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-notify-configurations-pages-concatenate-to-unpaged-list"
GROUP = "pagination"
SERVICES = ["pinpoint-sms-voice-v2"]

_NOTIFY_ID = re.compile(r"^[A-Za-z0-9_-]+$")
_COUNT = 3


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _read(sms, names: list[str], page_size: int | None, budget_s: float) -> list[list[dict]]:
    """Follow NextToken to its end, bounded by time: empty filtered pages grow with the account."""
    deadline = time.monotonic() + budget_s
    pages = []
    kwargs = {"Filters": [{"Name": "display-name", "Values": names}]}
    if page_size is not None:
        kwargs["MaxResults"] = page_size
    while True:
        resp = sms.describe_notify_configurations(**kwargs)
        pages.append(resp.get("NotifyConfigurations", []))
        token = resp.get("NextToken")
        if not token:
            return pages
        assert time.monotonic() < deadline, (
            f"paging did not end within {budget_s:.0f}s ({len(pages)} pages read)"
        )
        kwargs["NextToken"] = token


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Notify configurations read back one per page concatenate to exactly the unpaged answer,
    with no configuration twice, each carrying the display name and channels it was created with.

    Reference: https://docs.aws.amazon.com/pinpoint/latest/apireference_smsvoicev2/API_DescribeNotifyConfigurations.html
    """
    sms = ctx.client("pinpoint-sms-voice-v2")
    suffix = ctx.unique_name("s")[-8:]
    created: dict[str, str] = {}
    for i in range(_COUNT):
        display = f"S2R{i}-{suffix}"
        resp = sms.create_notify_configuration(
            DisplayName=display, UseCase="CODE_VERIFICATION", EnabledChannels=["SMS"],
            DeletionProtectionEnabled=False, Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        nid = resp["NotifyConfigurationId"]
        ctx.on_cleanup(_teardown(
            lambda n=nid: sms.delete_notify_configuration(NotifyConfigurationId=n),
            "ResourceNotFoundException"))
        assert _NOTIFY_ID.match(nid), f"NotifyConfigurationId has shape {nid!r}"
        created[nid] = display

    ids = sorted(created)
    names = sorted(created.values())
    budget = min(120.0, ctx.time_left() - 30)
    unpaged = _read(sms, names, None, budget)
    full = [c["NotifyConfigurationId"] for p in unpaged for c in p]
    assert sorted(full) == ids, f"unpaged read returned ids {sorted(full)!r}, expected {ids!r}"

    paged = _read(sms, names, 1, budget)
    filled = [len(p) for p in paged if p]
    assert filled == [1] * _COUNT, (
        f"MaxResults=1 returned non-empty page sizes {filled!r}, expected {_COUNT} pages of one"
    )
    concatenated = [c["NotifyConfigurationId"] for p in paged for c in p]
    assert len(concatenated) == len(set(concatenated)), (
        f"paged read returned a configuration twice: {concatenated!r}"
    )
    assert sorted(concatenated) == ids, (
        f"paged ids {sorted(concatenated)!r} differ from the {_COUNT} created"
    )

    seen = {c["NotifyConfigurationId"]: (c["DisplayName"], c["EnabledChannels"], c["UseCase"])
            for p in paged for c in p}
    expected = {n: (d, ["SMS"], "CODE_VERIFICATION") for n, d in created.items()}
    assert seen == expected, f"paged configurations read back as {seen!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
