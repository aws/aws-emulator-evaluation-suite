"""The DNS baseline is set up for a test and torn down with its teardowns, even after a hung
teardown of the test's own, and it publishes its identity's DKIM records."""

import threading
import time
from contextlib import contextmanager

import pytest

from fidelity_tests_runner.behavioral import run as run_module
from fidelity_tests_runner.behavioral.context import FIXED_CREDS, Context
from fidelity_tests_runner.behavioral.harness import (
    VERDICT_FAILED,
    VERDICT_PASSED,
)
from fidelity_tests_runner.prerequisites import DNS_BASELINE_TAG, prepare_check


class _Route53:
    """A Route 53 client holding hosted zones and their tags."""

    def __init__(self):
        self.zones: dict[str, dict] = {}
        self.tags: dict[str, list] = {}
        self.records: dict[str, set[str]] = {}

    def get_paginator(self, name):
        assert name == "list_hosted_zones"
        zones = list(self.zones.values())

        class _Pages:
            def paginate(self):
                yield {"HostedZones": zones}

        return _Pages()

    def list_tags_for_resource(self, ResourceType, ResourceId):
        return {"ResourceTagSet": {"Tags": self.tags.get(ResourceId, [])}}

    def create_hosted_zone(self, Name, CallerReference):
        zone_id = f"Z{len(self.zones) + 1}"
        self.zones[zone_id] = {"Id": f"/hostedzone/{zone_id}", "Name": f"{Name}.", "Config": {}}
        return {"HostedZone": self.zones[zone_id]}

    def change_tags_for_resource(self, ResourceType, ResourceId, AddTags):
        self.tags.setdefault(ResourceId, []).extend(AddTags)

    def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
        names = self.records.setdefault(HostedZoneId, set())
        for change in ChangeBatch["Changes"]:
            name = change["ResourceRecordSet"]["Name"]
            if change["Action"] == "DELETE":
                names.remove(name)
            else:
                names.add(name)

    def delete_hosted_zone(self, Id):
        assert not self.records.get(Id), "a zone with records is not empty"
        self.zones.pop(Id)


class _SesV2:
    def __init__(self):
        self.identities: set[str] = set()

    def create_email_identity(self, EmailIdentity):
        self.identities.add(EmailIdentity)
        return {"DkimAttributes": {"Tokens": [f"tok-{len(self.identities)}"]}}

    def get_email_identity(self, EmailIdentity):
        held = EmailIdentity in self.identities
        return {
            "DkimAttributes": {"Tokens": ["tok"] if held else []},
            "VerifiedForSendingStatus": held,
        }

    def delete_email_identity(self, EmailIdentity):
        self.identities.remove(EmailIdentity)


def test_a_baseline_is_published_for_the_test_and_deleted_after_it():
    route53, sesv2 = _Route53(), _SesV2()
    clients = {"route53": route53, "sesv2": sesv2}
    with prepare_check(["requires:dns-baseline"], clients.__getitem__):
        (zone_id,) = route53.zones
        (domain,) = sesv2.identities
        assert route53.tags[zone_id] == [DNS_BASELINE_TAG]
        assert {n.split("._domainkey.")[1] for n in route53.records[zone_id]} == {domain}
    assert route53.zones == {} and sesv2.identities == set()


def test_a_baseline_the_emulator_holds_is_used_and_kept():
    route53, sesv2 = _Route53(), _SesV2()
    clients = {"route53": route53, "sesv2": sesv2}
    zone = route53.create_hosted_zone(Name="held.example.net", CallerReference="x")["HostedZone"]
    route53.change_tags_for_resource(
        "hostedzone", zone["Id"].rsplit("/", 1)[-1], [DNS_BASELINE_TAG]
    )
    with prepare_check(["requires:dns-baseline"], clients.__getitem__):
        assert len(route53.zones) == 1 and sesv2.identities == set()
    assert len(route53.zones) == 1


def test_a_failed_setup_is_undone():
    route53, sesv2 = _Route53(), _SesV2()
    clients = {"route53": route53, "sesv2": sesv2}

    def refuse(EmailIdentity):
        raise RuntimeError("identity refused")

    sesv2.create_email_identity = refuse
    with pytest.raises(RuntimeError, match="identity refused"):
        with prepare_check(["requires:dns-baseline"], clients.__getitem__):
            pass
    assert route53.zones == {}


def test_tags_that_need_no_setup_are_ignored():
    with prepare_check(["phase:org", "resource:account-singleton:X Y", "axis:rejection"], None):
        pass


def test_a_failed_baseline_teardown_is_a_cleanup_failure_and_the_verdict_stands(monkeypatch):
    @contextmanager
    def baseline(tags, client_factory, **_):
        yield
        raise RuntimeError("baseline teardown failed")

    monkeypatch.setattr(run_module, "prepare_check", baseline)

    def check(ctx):
        raise AssertionError("differs")

    result = run_module.run_check(
        lambda: Context("http://127.0.0.1:9", creds=FIXED_CREDS),
        "c",
        "g",
        check,
        timeout_s=5,
        cleanup_timeout_s=5,
    )
    assert result.verdict == VERDICT_FAILED
    assert result.cleanup_failed and "baseline teardown failed" in result.cleanup_detail


def test_a_hung_own_teardown_still_runs_the_baseline_teardown(monkeypatch):
    released = threading.Event()

    @contextmanager
    def baseline(tags, client_factory, **_):
        yield
        released.set()

    monkeypatch.setattr(run_module, "prepare_check", baseline)

    def check(ctx):
        ctx.on_cleanup(lambda: time.sleep(30))

    result = run_module.run_check(
        lambda: Context("http://127.0.0.1:9", creds=FIXED_CREDS),
        "c",
        "g",
        check,
        timeout_s=5,
        cleanup_timeout_s=0.3,
    )
    assert result.verdict == VERDICT_PASSED
    assert released.wait(2), "the tags' setup teardown never ran"
    assert result.cleanup_failed
