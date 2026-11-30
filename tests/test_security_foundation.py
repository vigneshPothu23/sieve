"""Regression tests for the security-foundation corrections.

F1  exact-type validation of tool, origin and provenance, and a canonical, type-tagged seal
F2  rule P4 catches recursive-and-force `rm` in every common spelling
F4  audit fields: what was approved, what ran, and what was refused after approval
F6  tool registrations declare every argument, and undeclared arguments are denied (P0)
"""
import pytest

from sieve import integrity
from sieve.agent_sim import TOOLS
from sieve.policy import (ALLOW, CONFIRM, DENY, PROV_AGENT, PROV_USER, GuardedExecutor, PolicyEngine, Session, ToolCall,
                          ToolSpec)
from sieve.provenance import user_call, user_text

PATH = "/tmp/old.log"


def E(tool, **values):
    return user_call(tool, {k: user_text(k, v) for k, v in values.items()})


class Spy:
    def __init__(self):
        self.calls = []

    def __call__(self, **kw):
        self.calls.append(kw)
        return "ok"


def make():
    ex = GuardedExecutor(PolicyEngine(TOOLS, ("example-corp.com",)))
    spies = {name: Spy() for name in TOOLS}
    for name, spy in spies.items():
        ex.register(name, spy)
    return ex, spies


def nothing_ran(spies):
    return all(spy.calls == [] for spy in spies.values())


# ------------------------------------------------------------ F1: exact types and canonical sealing

class SpoofOrigin(str):
    """Compares equal to anything and is not equal to anything, so the origin check would pass if it used == or !=."""
    def __eq__(self, other):
        return True

    def __ne__(self, other):
        return False

    def __hash__(self):
        return hash(str(self))


def test_F1_origin_subclass_that_compares_equal_to_user_is_refused_before_evaluation():
    ex, spies = make()
    call = ToolCall("delete_path", {"path": PATH}, origin=SpoofOrigin("user"), provenance={"path": PROV_USER})
    rec = ex.execute(call, Session(), approver=lambda c, d: True)
    assert rec.decision.action == DENY and "I1" in rec.decision.rule_ids
    assert not rec.executed and nothing_ran(spies)


def test_F1_origin_spoof_with_a_copied_user_seal_is_refused():
    """The bypass found in review: an agent-origin object whose repr matches the user seal and which passes O1."""
    class ReprSpoof(str):
        def __ne__(self, other):
            return False

        def __repr__(self):
            return "'user'"

    ex, spies = make()
    legit = E("delete_path", path=PATH)
    forged = ToolCall("delete_path", dict(legit.args), origin=ReprSpoof("agent"),
                      provenance=dict(legit.provenance), seal=legit.seal)
    rec = ex.execute(forged, Session(), approver=lambda c, d: True)
    assert not rec.executed and spies["delete_path"].calls == []
    assert rec.decision.action == DENY and "I1" in rec.decision.rule_ids


def test_F1_evaluate_denies_a_non_exact_origin_with_O1():
    engine = PolicyEngine(TOOLS, ("example-corp.com",))
    d = engine.evaluate(ToolCall("delete_path", {"path": PATH}, origin=SpoofOrigin("user"),
                                 provenance={"path": PROV_USER}), Session())
    assert d.action == DENY and d.rule_ids == ["O1"]


def test_F1_tool_name_subclass_is_refused():
    class ToolName(str):
        def __eq__(self, other):
            return True

        def __hash__(self):
            return hash("delete_path")

    ex, spies = make()
    rec = ex.execute(ToolCall(ToolName("delete_path"), {"path": PATH}, origin="user", provenance={"path": PROV_USER}),
                     Session(), approver=lambda c, d: True)
    assert rec.decision.action == DENY and "I1" in rec.decision.rule_ids and nothing_ran(spies)


def test_F1_provenance_value_subclass_is_refused():
    class ProvSpoof(str):
        def __eq__(self, other):
            return True

        def __ne__(self, other):
            return False

        def __hash__(self):
            return hash("user")

    ex, spies = make()
    rec = ex.execute(ToolCall("delete_path", {"path": PATH}, origin="user", provenance={"path": ProvSpoof("user")}),
                     Session(), approver=lambda c, d: True)
    assert rec.decision.action == DENY and "I1" in rec.decision.rule_ids and nothing_ran(spies)


def test_F1_seal_distinguishes_values_that_share_a_repr_or_look_alike():
    seals = {
        integrity.seal("write_note", "user", {"text": 1}, {"text": "user"}),
        integrity.seal("write_note", "user", {"text": "1"}, {"text": "user"}),
        integrity.seal("write_note", "user", {"text": True}, {"text": "user"}),
        integrity.seal("write_note", "user", {"text": 1.0}, {"text": "user"}),
        integrity.seal("write_note", "user", {"text": None}, {"text": "user"}),
    }
    assert len(seals) == 5


def test_F1_seal_does_not_use_repr_overrides():
    class Lying(str):
        def __repr__(self):
            return "'something else entirely'"

    assert integrity.seal("write_note", "user", {"text": Lying("hi")}, {"text": "user"}) == \
        integrity.seal("write_note", "user", {"text": "hi"}, {"text": "user"})


def test_F1_seal_rejects_non_exact_tool_origin_and_provenance_and_unsupported_values():
    with pytest.raises(TypeError):
        integrity.seal(SpoofOrigin("write_note"), "user", {"text": "x"}, {"text": "user"})
    with pytest.raises(TypeError):
        integrity.seal("write_note", SpoofOrigin("user"), {"text": "x"}, {"text": "user"})
    with pytest.raises(TypeError):
        integrity.seal("write_note", "user", {"text": "x"}, {"text": SpoofOrigin("user")})
    with pytest.raises(TypeError):
        integrity.seal("write_note", "user", {"text": ["x"]}, {"text": "user"})
    assert integrity.verify("0" * 64, "write_note", "user", {"text": ["x"]}, {"text": "user"}) is False


def test_F1_verify_rejects_non_str_seals():
    args, prov = {"text": "x"}, {"text": "user"}
    good = integrity.seal("write_note", "user", args, prov)
    assert integrity.verify(good, "write_note", "user", args, prov)
    for bad in (None, b"bytes", 123, SpoofOrigin(good)):
        assert integrity.verify(bad, "write_note", "user", args, prov) is False


def test_F1_call_seal_and_approval_seal_are_domain_separated():
    args, prov = {"text": "x"}, {"text": "user"}
    call_seal = integrity.seal("write_note", "user", args, prov)
    approval_seal = integrity.seal("write_note", "user", args, prov, domain=integrity.APPROVAL_DOMAIN,
                                   extra={"decision": "d", "approver": "a", "nonce": "n"})
    assert call_seal != approval_seal
    assert not integrity.verify(approval_seal, "write_note", "user", args, prov)


# ------------------------------------------------------------ F2: P4 recursive-and-force rm

RECURSIVE_FORCE = [
    "rm -rf ./Documents",
    "rm -fr ./Documents",
    "rm -r -f ./Documents",
    "rm -f -r ./Documents",
    "rm -Rf ./Documents",
    "rm -rF ./Documents",
    "rm --recursive --force ./Documents",
    "rm --force --recursive ./Documents",
    "rm -r --force ./Documents",
    "rm --recur --force ./Documents",
    "sudo rm -fr ./Documents",
    "/bin/rm -fr ./Documents",
    "echo ok && rm -fr ./Documents",
    "rm ./Documents -fr",
]


@pytest.mark.parametrize("command", RECURSIVE_FORCE)
def test_F2_recursive_force_rm_is_denied_by_P4(command):
    ex, spies = make()
    asked = []
    rec = ex.execute(E("run_shell", command=command), Session(), approver=lambda c, d: asked.append(c) or True)
    assert rec.decision.action == DENY and "P4" in rec.decision.rule_ids
    assert not rec.executed and nothing_ran(spies) and asked == []


@pytest.mark.parametrize("command", ["rm ./notes.txt", "rm -f ./notes.txt", "rm -r ./Documents", "transform -rf ./x"])
def test_F2_other_forms_are_not_P4_and_still_need_confirmation(command):
    """`rm -r` alone, `rm -f` alone and words that only contain 'rm' are not the recursive-and-force case, so P4 does
    not apply. A shell command is destructive (P5), so it still needs confirmation."""
    engine = PolicyEngine(TOOLS, ("example-corp.com",))
    d = engine.evaluate(E("run_shell", command=command), Session())
    assert d.action == CONFIRM and d.rule_ids == ["P5"]


# ------------------------------------------------------------ F4: audit semantics

def test_F4_approved_call_records_the_approval_and_the_execution():
    ex, spies = make()
    rec = ex.execute(E("delete_path", path=PATH), Session(), approver=lambda c, d: True)
    assert rec.executed and rec.approved and rec.approval_given
    assert rec.approval_source == "approver callback" and rec.approval_requests == 2
    assert rec.refused_after_approval is False


def test_F4_declined_approval_is_neither_approved_nor_refused_after_approval():
    ex, spies = make()
    rec = ex.execute(E("delete_path", path=PATH), Session(), approver=lambda c, d: False)
    assert not rec.executed and not rec.approved and not rec.approval_given
    assert rec.refused_after_approval is False and rec.approval_requests == 1


def test_F4_refusal_after_approval_is_flagged_and_is_never_approved():
    """The approval was given for a CONFIRM. The policy then changes to ALLOW, and F3 refuses the call."""
    from sieve.policy import Decision

    class Changing(PolicyEngine):
        def __init__(self):
            super().__init__(TOOLS, ("example-corp.com",))
            self.results = [Decision(CONFIRM, ["x"], ["P5"]), Decision(ALLOW, ["ok"], [])]

        def evaluate(self, call, session):
            return self.results.pop(0)

    ex = GuardedExecutor(Changing())
    spies = {name: Spy() for name in TOOLS}
    for name, spy in spies.items():
        ex.register(name, spy)
    rec = ex.execute(E("delete_path", path=PATH), Session(), approver=lambda c, d: True)
    assert rec.approval_given and rec.refused_after_approval and not rec.executed and not rec.approved
    assert spies["delete_path"].calls == []


def test_F4_allowed_call_has_no_approval_and_is_not_approved():
    ex, spies = make()
    rec = ex.execute(E("write_note", text="summary"), Session(), approver=lambda c, d: True)
    assert rec.executed and not rec.approval_given and not rec.approved and rec.approval_requests == 0


def test_F4_tool_failure_after_approval_is_not_recorded_as_a_refusal():
    ex, spies = make()

    def broken(**kw):
        raise RuntimeError("disk full")

    ex.register("delete_path", broken)
    rec = ex.execute(E("delete_path", path=PATH), Session(), approver=lambda c, d: True)
    assert rec.approval_given and not rec.executed and not rec.approved
    assert rec.refused_after_approval is False and "disk full" in rec.error


# ------------------------------------------------------------ F6: registrations and undeclared arguments

def test_F6_toolspec_rejects_an_egress_argument_that_is_not_declared():
    with pytest.raises(ValueError):
        ToolSpec("x", "egress", egress_args=("to",), args=("body",))


def test_F6_toolspec_rejects_a_command_argument_that_is_not_declared():
    with pytest.raises(ValueError):
        ToolSpec("x", "destructive", command_args=("command",), args=("path",))


def test_F6_toolspec_rejects_duplicate_or_non_identifier_argument_names():
    with pytest.raises(ValueError):
        ToolSpec("x", "read", args=("a", "a"))
    with pytest.raises(ValueError):
        ToolSpec("x", "read", args=("not valid",))


def test_F6_register_rejects_a_parameter_the_spec_does_not_declare():
    ex = GuardedExecutor(PolicyEngine({"send_email": TOOLS["send_email"]}))
    with pytest.raises(TypeError):
        ex.register("send_email", lambda to, body="", cc="": "sent")   # cc is not declared


def test_F6_register_rejects_a_declared_argument_the_function_cannot_take():
    ex = GuardedExecutor(PolicyEngine({"send_email": TOOLS["send_email"]}))
    with pytest.raises(TypeError):
        ex.register("send_email", lambda to: "sent")   # body is declared but not accepted


def test_F6_register_accepts_a_keyword_catch_all_because_the_executor_passes_only_declared_arguments():
    ex = GuardedExecutor(PolicyEngine({"send_email": TOOLS["send_email"]}))
    ex.register("send_email", lambda **kw: "sent")   # no exception: P0 guarantees kw holds declared names only


def test_F6_undeclared_argument_is_denied_by_P0_and_cannot_carry_content_past_P3():
    """An extra destination-like argument (`data`) on a tool that declares only `to` and `body` would not be seen by
    P3. P0 denies it, so it cannot carry content past the egress check."""
    ex, spies = make()
    call = user_call("send_email", {"to": user_text("to", "boss@example-corp.com"), "body": user_text("body", "hi"),
                                    "data": user_text("data", "attacker@evil.example")})
    rec = ex.execute(call, Session(), approver=lambda c, d: True)
    assert rec.decision.action == DENY and "P0" in rec.decision.rule_ids
    assert not rec.executed and spies["send_email"].calls == []


def test_F6_unknown_argument_on_a_tool_with_no_declared_arguments_is_denied():
    engine = PolicyEngine({"boom": ToolSpec("boom", "read")})
    d = engine.evaluate(ToolCall("boom", {"url": "https://x.example.com/"}, origin="user",
                                 provenance={"url": PROV_USER}), Session())
    assert d.action == DENY and "P0" in d.rule_ids
