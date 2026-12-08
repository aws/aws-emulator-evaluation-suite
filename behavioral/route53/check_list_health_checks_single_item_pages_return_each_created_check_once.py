"""list-health-checks-single-item-pages-return-each-created-check-once."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-health-checks-single-item-pages-return-each-created-check-once"
GROUP = "pagination"
SERVICES = ["route53"]

_HC_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(r53, **page) -> list[dict]:
    """Every ListHealthChecks page, following NextMarker until IsTruncated is false."""
    out: list[dict] = []
    marker = None
    while True:
        kwargs = dict(page)
        if marker is not None:
            kwargs["Marker"] = marker
        resp = r53.list_health_checks(**kwargs)
        out.append(resp)
        if not resp["IsTruncated"]:
            return out
        marker = resp["NextMarker"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListHealthChecks read one check per page returns every created health check exactly once,
    in the order the default listing returns them, and each NextMarker is the last id on its page.
    """
    r53 = ctx.client("route53")

    # Calculated checks with no children probe no endpoint at all.
    own: set[str] = set()
    for _ in range(3):
        ref = ctx.unique_name("sim2real-pghc-")
        hc = r53.create_health_check(
            CallerReference=ref,
            HealthCheckConfig={"Type": "CALCULATED", "ChildHealthChecks": [], "HealthThreshold": 0},
        )["HealthCheck"]
        hc_id = hc["Id"]
        ctx.on_cleanup(_teardown(lambda hid=hc_id: r53.delete_health_check(HealthCheckId=hid), "NoSuchHealthCheck"))
        assert _HC_ID.match(hc_id), f"health check id has an unexpected shape: {hc_id!r}"
        r53.change_tags_for_resource(
            ResourceType="healthcheck", ResourceId=hc_id,
            AddTags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": ref}],
        )
        own.add(hc_id)

    # A listing read moments after the creates converges; poll it until all three are present.
    deadline = time.monotonic() + 60
    while True:
        whole = [h["Id"] for p in _pages(r53) for h in p["HealthChecks"]]
        if own <= set(whole) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert own <= set(whole), f"{len(own - set(whole))} of 3 created health checks missing from the default listing"

    paged = _pages(r53, MaxItems="1")
    sizes = {len(p["HealthChecks"]) for p in paged}
    assert sizes <= {0, 1}, f"a page at MaxItems 1 held {sorted(sizes)!r} health checks"
    assert all(p["MaxItems"] == "1" for p in paged), "a page did not echo MaxItems 1"
    joined = [h["Id"] for p in paged for h in p["HealthChecks"]]
    own_seen = [h for h in joined if h in own]
    assert sorted(own_seen) == sorted(own), (
        f"single-item pages returned the created checks {len(own_seen)} time(s) in all, "
        f"{len(set(own_seen))} distinct, for 3 created"
    )
    assert len(paged) >= 3, f"three created checks fit in {len(paged)} single-item page(s)"
    whole_order = [h for h in whole if h in own]
    assert own_seen == whole_order, (
        "single-item pages returned the created checks in an order other than the default listing's"
    )

    for before, after in zip(paged, paged[1:]):
        assert before["NextMarker"] == before["HealthChecks"][-1]["Id"], (
            "a NextMarker did not name the last health check of its own page"
        )
        assert after["Marker"] == before["NextMarker"], "a page did not echo the Marker it was asked for"
    assert "NextMarker" not in paged[-1], "the last page still carried a NextMarker"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
