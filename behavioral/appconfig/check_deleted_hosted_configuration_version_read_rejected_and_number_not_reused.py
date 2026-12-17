"""deleted-hosted-configuration-version-read-rejected-and-number-not-reused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-hosted-configuration-version-read-rejected-and-number-not-reused"
GROUP = "hosted-versions"
SERVICES = ["appconfig"]

_TAGS = {"sim2real": "appconfig-hosted-version-delete"}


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


def _refusal(fn, account: str) -> tuple:
    """``(code, message)`` of the ClientError ``fn`` raises, the caller's account masked.

    An unexpected success raises.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"].replace(account, "<account>")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _body(n: int) -> bytes:
    return json.dumps({"revision": n, "flag": f"value-{n}"}).encode()


def _listed(ac, app_id, cp_id):
    """Every hosted version number of the profile, across all pages."""
    numbers, kwargs = [], {"ApplicationId": app_id, "ConfigurationProfileId": cp_id}
    for _ in range(20):
        resp = ac.list_hosted_configuration_versions(MaxResults=50, **kwargs)
        numbers += [item["VersionNumber"] for item in resp["Items"]]
        if not resp.get("NextToken"):
            return numbers
        kwargs["NextToken"] = resp["NextToken"]
    raise AssertionError(f"version list did not end in 20 pages: {numbers!r}")


def _list_until(ac, app_id, cp_id, want, timeout_s=60.0):
    """Poll the version list until it equals ``want`` as a set; return it sorted."""
    deadline = time.monotonic() + timeout_s
    while True:
        got = sorted(_listed(ac, app_id, cp_id))
        if got == sorted(want):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"listed versions {got!r}, expected {sorted(want)!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deleted hosted version reads ResourceNotFoundException; its neighbours keep their bytes.

    The list drops only that number, and the next version takes a new number, never the freed one.
    """
    ac = ctx.client("appconfig")
    app_id = ac.create_application(Name=ctx.unique_name("sim2real-achv-del-"), Tags=_TAGS)["Id"]
    ctx.on_cleanup(_teardown(lambda: ac.delete_application(ApplicationId=app_id),
                             "ResourceNotFoundException"))
    cp_id = ac.create_configuration_profile(
        ApplicationId=app_id, Name=ctx.unique_name("sim2real-achv-cp-"), LocationUri="hosted",
        Tags=_TAGS,
    )["Id"]
    ctx.on_cleanup(_teardown(
        lambda: ac.delete_configuration_profile(ApplicationId=app_id, ConfigurationProfileId=cp_id),
        "ResourceNotFoundException"))

    def _create(n):
        num = ac.create_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=cp_id, Content=_body(n),
            ContentType="application/json",
        )["VersionNumber"]
        ctx.on_cleanup(_teardown(
            lambda v=num: ac.delete_hosted_configuration_version(
                ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=v),
            "ResourceNotFoundException"))
        return num

    created = [_create(n) for n in (1, 2, 3)]
    assert created == [1, 2, 3], f"three new versions were numbered {created!r}"

    def _get(v):
        return ac.get_hosted_configuration_version(
            ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=v)

    # Positive control: the version about to be deleted is readable with its own bytes.
    before = _get(2)["Content"].read()
    assert before == _body(2), f"version 2 read {before!r} before the delete"

    ac.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=2)

    missing = ("ResourceNotFoundException",
               f"Hosted Configuration Version with Application Id {app_id}, Configuration Profile "
               f"Id {cp_id}, and Version 2 could not be found for account <account>")
    got = _refusal(lambda: _get(2), ctx.account)
    assert got == missing, f"reading the deleted version gave {got!r}, expected {missing!r}"
    for v in (1, 3):
        content = _get(v)["Content"].read()
        assert content == _body(v), f"version {v} reads {content!r} after deleting version 2"
    listed = _list_until(ac, app_id, cp_id, [1, 3])
    assert listed == [1, 3], f"listed versions after the delete {listed!r}"

    again = _refusal(lambda: ac.delete_hosted_configuration_version(
        ApplicationId=app_id, ConfigurationProfileId=cp_id, VersionNumber=2), ctx.account)
    assert again == missing, f"deleting version 2 twice gave {again!r}, expected {missing!r}"

    fourth = _create(4)
    assert fourth == 4, f"the version after deleting 2 of 3 was numbered {fourth!r}, expected 4"
    still = _refusal(lambda: _get(2), ctx.account)
    assert still == missing, f"version 2 after a new version was created reads {still!r}"
    newest = _get(4)["Content"].read()
    assert newest == _body(4), f"version 4 reads {newest!r}"
    final = _list_until(ac, app_id, cp_id, [1, 3, 4])
    assert final == [1, 3, 4], f"final listed versions {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
