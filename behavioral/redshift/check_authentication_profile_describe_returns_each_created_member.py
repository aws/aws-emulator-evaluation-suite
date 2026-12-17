"""authentication-profile-describe-returns-each-created-member."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "authentication-profile-describe-returns-each-created-member"
GROUP = "authentication-profile"
SERVICES = ["redshift"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _profiles_named(rs, name: str) -> list[dict]:
    return rs.describe_authentication_profiles(AuthenticationProfileName=name)[
        "AuthenticationProfiles"
    ]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A profile read back by name carries the created name and a content document equal to the
    one sent, member by member and with no member added, while a sibling keeps its own.
    """
    rs = ctx.client("redshift")
    first = ctx.unique_name("sim2real-rs-apmember-a-")
    second = ctx.unique_name("sim2real-rs-apmember-b-")

    first_doc = {
        "App_Name": "reporting-console",
        "AutoCreate": "true",
        "DbGroups": "analysts,auditors",
        "Timeout": "45",
        "sslmode": "require",
    }
    second_doc = {"App_Name": "nightly-loader", "AutoCreate": "false"}
    first_text = json.dumps(first_doc)

    made = rs.create_authentication_profile(
        AuthenticationProfileName=first, AuthenticationProfileContent=first_text
    )
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_authentication_profile(AuthenticationProfileName=first),
        "AuthenticationProfileNotFoundFault",
    ))
    rs.create_authentication_profile(
        AuthenticationProfileName=second, AuthenticationProfileContent=json.dumps(second_doc)
    )
    ctx.on_cleanup(_teardown(
        lambda: rs.delete_authentication_profile(AuthenticationProfileName=second),
        "AuthenticationProfileNotFoundFault",
    ))
    assert made["AuthenticationProfileName"] == first, (
        f"create answered name {made['AuthenticationProfileName']!r}, expected {first!r}"
    )
    assert json.loads(made["AuthenticationProfileContent"]) == first_doc, (
        f"create answered content {made['AuthenticationProfileContent']!r}"
    )

    found = _profiles_named(rs, first)
    assert [p["AuthenticationProfileName"] for p in found] == [first], (
        f"a read by name returned {len(found)} profile(s) with names "
        f"{[p['AuthenticationProfileName'] == first for p in found]!r} matching"
    )
    stored = json.loads(found[0]["AuthenticationProfileContent"])
    drift = {
        k: (stored.get(k), v) for k, v in first_doc.items() if stored.get(k) != v
    }
    assert not drift, f"content members read back differently (got, sent): {drift!r}"
    extra = sorted(set(stored) - set(first_doc))
    assert extra == [], f"the stored content gained members the create never set: {extra!r}"

    sibling = _profiles_named(rs, second)
    assert len(sibling) == 1, f"a read of the sibling returned {len(sibling)} profile(s)"
    assert json.loads(sibling[0]["AuthenticationProfileContent"]) == second_doc, (
        f"the sibling's content read back as {sibling[0]['AuthenticationProfileContent']!r}"
    )

    listed = {
        p["AuthenticationProfileName"]: json.loads(p["AuthenticationProfileContent"])
        for p in rs.describe_authentication_profiles()["AuthenticationProfiles"]
        if p["AuthenticationProfileName"] in (first, second)
    }
    assert listed == {first: first_doc, second: second_doc}, (
        f"an unfiltered read listed own profiles {sorted(listed)!r} with contents {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
