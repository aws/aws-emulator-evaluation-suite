"""put-form-type-client-token-replay-returns-original-without-reapplying."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-form-type-client-token-replay-returns-original-without-reapplying"
GROUP = "idempotency"
SERVICES = ["glue"]


def _refusal(fn) -> tuple[str, str]:
    """(Code, Message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "EntityNotFoundException":
                raise

    return run_undo


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PutFormType retried with its ClientToken returns the first answer and changes nothing,
    the same token on a different schema is refused, and a fresh token updates the form type.
    """
    glue = ctx.client("glue")
    name = "Sim2real" + uuid.uuid4().hex[:12]
    first_token = str(uuid.uuid4())
    schema_a = f"structure {name} {{ steward: String }}"
    schema_b = f"structure {name} {{ steward: Integer }}"
    schema_c = f"structure {name} {{ region: String\n rank: Integer }}"

    created = glue.put_form_type(Name=name, Schema=schema_a, ClientToken=first_token)
    ctx.on_cleanup(_gone_ok(lambda: glue.delete_form_type(Identifier=name)))
    assert (created["Id"], created["Name"], created["Schema"]) == (name, name, schema_a), (
        f"PutFormType answered {created!r}, expected Id and Name {name!r} with the sent schema"
    )

    retried = glue.put_form_type(Name=name, Schema=schema_a, ClientToken=first_token)
    assert (retried["Id"], retried["Schema"]) == (name, schema_a), (
        f"the identical retry answered {retried!r}, expected the first answer"
    )

    code, message = _refusal(
        lambda: glue.put_form_type(Name=name, Schema=schema_b, ClientToken=first_token)
    )
    assert (code, message) == ("ConcurrentModificationException", "Not fully identical request"), (
        f"reusing the ClientToken with another schema gave {(code, message)!r}"
    )
    stored = glue.get_form_type(Identifier=name)["Schema"]
    assert stored == schema_a, f"after the refused reuse GetFormType holds {stored!r}, not {schema_a!r}"

    updated = glue.put_form_type(Name=name, Schema=schema_c, ClientToken=str(uuid.uuid4()))
    assert updated["Schema"] == schema_c, f"a fresh token answered schema {updated['Schema']!r}"
    stored = glue.get_form_type(Identifier=name)["Schema"]
    assert stored == schema_c, f"after the fresh-token put GetFormType holds {stored!r}, not {schema_c!r}"

    replay = glue.put_form_type(Name=name, Schema=schema_a, ClientToken=first_token)
    assert (replay["Id"], replay["Schema"]) == (name, schema_a), (
        f"replaying the first request answered {replay!r}, expected its original answer"
    )
    stored = glue.get_form_type(Identifier=name)["Schema"]
    assert stored == schema_c, (
        f"the replay re-applied the old schema: GetFormType holds {stored!r}, expected {schema_c!r}"
    )



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
