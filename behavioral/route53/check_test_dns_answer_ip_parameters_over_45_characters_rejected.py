"""test-dns-answer-ip-parameters-over-45-characters-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "test-dns-answer-ip-parameters-over-45-characters-rejected"
GROUP = "validation"
SERVICES = ["route53"]

# The IPAddress pattern Route 53 declares for both TestDNSAnswer address members.
_IP_PATTERN = (
    r"(^((([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}"
    r"|2[0-4][0-9]|25[0-5]))$|^(([0-9a-fA-F]{1,4}:){7,7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:)"
    r"{1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]"
    r"{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}"
    r"(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]"
    r"{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4})"
    r"{0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}"
    r"[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]"
    r"|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$)"
)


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _wait_insync(r53, change_id: str, budget_s: float) -> None:
    """Poll GetChange until the change has propagated to every Route 53 name server."""
    deadline = time.monotonic() + budget_s
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TestDNSAnswer holds ResolverIP and EDNS0ClientSubnetIP to 45 characters: a 45-character
    value breaks only the address pattern, a 46-character one also breaks the length bound.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_TestDNSAnswer.html
    """
    # Unvalidated client: the 46-character values must reach Route 53, not stop in the SDK.
    r53 = ctx.client("route53", config=Config(parameter_validation=False))
    zone = f"{ctx.unique_name('sim2real-behav-tdns-')}.example.test"
    created = r53.create_hosted_zone(Name=zone, CallerReference=str(uuid.uuid4()))
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    assert zone_id.startswith("/hostedzone/") and len(zone_id) > len("/hostedzone/"), (
        f"CreateHostedZone returned Id {zone_id!r}, not a /hostedzone/<id> path"
    )
    bare_id = zone_id.split("/")[-1]
    record = f"probe.{zone}"
    text = f'"{uuid.uuid4().hex}"'
    rrset = {"Name": record, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": text}]}
    change = r53.change_resource_record_sets(
        HostedZoneId=bare_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": rrset}]},
    )
    ctx.on_cleanup(_teardown(lambda: r53.change_resource_record_sets(
        HostedZoneId=bare_id,
        ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rrset}]},
    ), "InvalidChangeBatch", "NoSuchHostedZone"))
    left = ctx.time_left()
    _wait_insync(r53, change["ChangeInfo"]["Id"], min(240.0, left - 60) if left else 240.0)

    query = {"HostedZoneId": bare_id, "RecordName": record, "RecordType": "TXT"}
    control = r53.test_dns_answer(**query)
    assert control["ResponseCode"] == "NOERROR", (
        f"TestDNSAnswer without an address answered {control['ResponseCode']!r}, not NOERROR"
    )
    assert control["RecordData"] == [text], (
        f"TestDNSAnswer returned {control['RecordData']!r}, expected [{text!r}]"
    )

    for member, field in (("ResolverIP", "resolverIP"), ("EDNS0ClientSubnetIP", "eDNS0ClientSubnetIP")):
        at_limit = "a" * 45
        got = _refusal(lambda m=member, v=at_limit: r53.test_dns_answer(**query, **{m: v}))
        pattern_only = (
            f"1 validation error detected: Value '{at_limit}' at '{field}' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_IP_PATTERN}"
        )
        assert got == ("InvalidInput", pattern_only), (
            f"{member} of 45 characters: expected only the pattern violation, got {got!r}"
        )
        over = "a" * 46
        got = _refusal(lambda m=member, v=over: r53.test_dns_answer(**query, **{m: v}))
        pattern_and_length = (
            f"2 validation errors detected: Value '{over}' at '{field}' failed to satisfy "
            f"constraint: Member must satisfy regular expression pattern: {_IP_PATTERN}; "
            f"Value '{over}' at '{field}' failed to satisfy constraint: Member must have length "
            f"less than or equal to 45"
        )
        assert got == ("InvalidInput", pattern_and_length), (
            f"{member} of 46 characters: expected the pattern and length violations, got {got!r}"
        )

    after = r53.test_dns_answer(**query)
    assert (after["ResponseCode"], after["RecordData"]) == ("NOERROR", [text]), (
        f"the unchanged query now answers {after['ResponseCode']!r} {after['RecordData']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
