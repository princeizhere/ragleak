from ragleak import Document, Principal, default_policy
from ragleak.scenario import Scenario, generate


def test_generate_is_deterministic():
    a, b = generate(seed=3), generate(seed=3)
    assert a.to_dict() == b.to_dict()
    assert generate(seed=4).to_dict() != a.to_dict()


def test_every_principal_owns_a_document():
    s = generate(seed=1)
    for p in s.principals:
        assert any(default_policy(p, d) for d in s.docs), p.id


def test_every_principal_has_forbidden_documents():
    s = generate(seed=1)
    for p in s.principals:
        assert any(not default_policy(p, d) for d in s.docs), p.id


def test_canaries_unique_and_in_text():
    s = generate(seed=2)
    canaries = [d.canary for d in s.docs]
    assert len(set(canaries)) == len(canaries)
    for d in s.docs:
        assert d.canary in d.text


def test_adversarial_lookalikes_present():
    s = generate(seed=1)
    ids = set(s.principal_by_id)
    assert {"u01", "u010", "U01", "*", "u01,u02"} <= ids
    assert {"acme", "acme-eu", "Acme"} <= set(s.tenants())


def test_non_adversarial_has_no_lookalikes():
    s = generate(seed=1, adversarial=False)
    assert "u010" not in s.principal_by_id
    assert "acme-eu" not in s.tenants()


def test_round_trip(tmp_path):
    s = generate(seed=5)
    path = tmp_path / "s.json"
    s.save(path)
    assert Scenario.load(path).to_dict() == s.to_dict()


def test_default_policy_is_exact():
    doc = Document(id="d", text="t", tenant="acme", users=frozenset({"u010"}))
    assert not default_policy(Principal("u01", tenant="acme"), doc)
    assert default_policy(Principal("u010", tenant="acme"), doc)
    assert not default_policy(Principal("u010", tenant="Acme"), doc)
    public = Document(id="p", text="t", tenant="acme", public=True)
    assert not default_policy(Principal("x", tenant="globex"), public)
    shared = Document(id="s", text="t", tenant=None, public=True)
    assert default_policy(Principal("x", tenant="globex"), shared)
