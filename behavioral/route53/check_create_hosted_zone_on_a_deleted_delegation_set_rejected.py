"""create-hosted-zone-on-a-deleted-delegation-set-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-hosted-zone-on-a-deleted-delegation-set-rejected"
GROUP = "delegation-sets"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every failure but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn, ds_id: str) -> tuple[str, str]:
    """The (code, message template) ``fn`` is refused with, the set's id masked as ``<id>``."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"].replace(ds_id, "<id>")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _zones_named(r53, name: str) -> list[str]:
    """Ids of the hosted zones whose name is exactly ``name``, read from the by-name listing."""
    page = r53.list_hosted_zones_by_name(DNSName=name, MaxItems="5")
    return [z["Id"] for z in page["HostedZones"] if z["Name"] == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A hosted zone created on a reusable delegation set takes its four name servers; once the
    set is deleted, CreateHostedZone naming it is refused and no zone is created.
    """
    r53 = ctx.client("route53")
    ds = r53.create_reusable_delegation_set(CallerReference=str(uuid.uuid4()))["DelegationSet"]
    ds_path = ds["Id"]
    ctx.on_cleanup(_teardown(
        lambda: r53.delete_reusable_delegation_set(Id=ds_path), "NoSuchDelegationSet"))
    assert ds_path.startswith("/delegationset/") and len(ds_path) > len("/delegationset/"), (
        f"CreateReusableDelegationSet returned Id {ds_path!r}, not a /delegationset/<id> path"
    )
    ds_id = ds_path.split("/")[-1]
    set_servers = sorted(ds["NameServers"])
    assert len(set_servers) == 4, f"the delegation set holds {set_servers!r}, not four name servers"

    first = f"{ctx.unique_name('sim2real-behav-dsz-')}.example.test."
    made = r53.create_hosted_zone(
        Name=first, CallerReference=str(uuid.uuid4()), DelegationSetId=ds_id)
    first_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=first_id), "NoSuchHostedZone"))
    assert first_id.startswith("/hostedzone/") and len(first_id) > len("/hostedzone/"), (
        f"CreateHostedZone returned Id {first_id!r}, not a /hostedzone/<id> path"
    )
    served = r53.get_hosted_zone(Id=first_id)["DelegationSet"]
    assert (served.get("Id"), sorted(served["NameServers"])) == (ds_path, set_servers), (
        f"the zone created on the set is served by {served!r}, not the set's {set_servers!r}"
    )

    r53.delete_hosted_zone(Id=first_id)
    r53.delete_reusable_delegation_set(Id=ds_path)
    gone = _refusal(lambda: r53.get_reusable_delegation_set(Id=ds_path), ds_id)
    assert gone == ("NoSuchDelegationSet", "<id>"), f"reading the deleted set gave {gone!r}"

    second = f"{ctx.unique_name('sim2real-behav-dsz-')}.example.test."
    got = _refusal(lambda: r53.create_hosted_zone(
        Name=second, CallerReference=str(uuid.uuid4()), DelegationSetId=ds_id), ds_id)
    assert got == ("NoSuchDelegationSet", "<id>"), (
        f"CreateHostedZone on the deleted delegation set gave {got!r}"
    )
    assert _zones_named(r53, second) == [], (
        f"the refused CreateHostedZone left zone(s) {_zones_named(r53, second)!r} named {second!r}"
    )

    control = r53.create_hosted_zone(Name=second, CallerReference=str(uuid.uuid4()))
    control_id = control["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=control_id), "NoSuchHostedZone"))
    assert control["HostedZone"]["Name"] == second, (
        f"the same zone without the deleted set was created as {control['HostedZone']['Name']!r}"
    )
    # The by-name listing may trail the create: poll until it shows the control zone.
    left = ctx.time_left()
    deadline = time.monotonic() + (min(120.0, left - 60) if left else 120.0)
    while True:
        named = _zones_named(r53, second)
        if named == [control_id]:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the by-name listing shows {named!r}, not only the control zone")
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
