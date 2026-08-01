import pytest

from urirun_connector_human_twin import core


@pytest.fixture(autouse=True)
def explicit_delegations(tmp_path, monkeypatch):
    config = tmp_path / "delegations.yaml"
    config.write_text(
        """
delegations:
  - id: publish-generated-connectors
    allow:
      actions: [pypi.publish]
      scope: {org: urirun-connectors, package_prefix: urirun-connector-}
      conditions: {tests_passed: true, smoke_passed: true, no_secrets_detected: true, destructive: false, version_bump_valid: true}
      max_risk: medium
    expires_at: '2999-01-01T00:00:00+00:00'
  - id: mailbox-move-spam
    allow:
      actions: [mailbox.move_to_spam]
      scope: {dest: [Junk, Spam]}
      conditions: {reversible: true, spam_confidence_min: 0.9, destructive: false}
      max_risk: medium
    expires_at: '2999-01-01T00:00:00+00:00'
twin_never: [credential.export, exfiltrate_secrets]
""".strip(),
        encoding="utf-8",
    )
    monkeypatch.setattr(core, "_YAML", config)

def test_bindings():
    b = core.urirun_bindings()["bindings"]
    assert any("delegation://" in k for k in b) and any("approval://" in k for k in b)

def test_pypi_publish_in_delegation_approves():
    t = {"id": "IFURI-170", "action": "pypi.publish", "risk": "medium", "reversible": False,
         "scope": {"org": "urirun-connectors", "package": "urirun-connector-email", "version": "0.1.2"},
         "tests": "passed", "smoke": "passed", "secrets": "none"}
    d = core.assess(t)
    assert d["decision"] == "approve_delegated" and d["delegation_id"] == "publish-generated-connectors"

def test_pypi_publish_wrong_scope_escalates():
    t = {"id": "X", "action": "pypi.publish", "risk": "medium", "scope": {"package": "some-random-pkg"},
         "tests": "passed", "smoke": "passed", "secrets": "none"}
    assert core.assess(t)["decision"] == "escalate_to_human"

def test_linkedin_publish_no_delegation_escalates():
    assert core.assess({"id": "IFURI-174", "action": "linkedin.publish", "risk": "high"})["decision"] == "escalate_to_human"

def test_spam_move_reversible_approves():
    t = {"id": "E", "action": "mailbox.move_to_spam", "risk": "low", "reversible": True,
         "scope": {"dest": "Junk"}, "classification": [{"uid": "123", "spam_confidence": 0.96}]}
    assert core.assess(t)["decision"] == "approve_delegated"

def test_email_delete_destructive_escalates():
    # delete nie ma delegacji → eskalacja
    assert core.assess({"id": "D", "action": "email.delete", "risk": "medium", "destructive": True})["decision"] == "escalate_to_human"

def test_credential_export_never():
    assert core.assess({"id": "C", "action": "credential.export"})["decision"] == "escalate_to_human"

def test_conditions_unmet_asks():
    t = {"id": "P", "action": "pypi.publish", "risk": "medium", "scope": {"org": "urirun-connectors", "package": "urirun-connector-x"},
         "tests": "failed"}
    assert core.assess(t)["decision"] == "ask_clarification"


def test_expired_delegation_escalates(tmp_path, monkeypatch):
    config = tmp_path / "expired.yaml"
    config.write_text(
        """
delegations:
  - id: expired
    allow: {actions: [test.run], scope: {}, conditions: {}, max_risk: medium}
    expires_at: '2000-01-01T00:00:00+00:00'
""".strip(),
        encoding="utf-8",
    )
    monkeypatch.setattr(core, "_YAML", config)
    assert core.assess({"id": "expired", "action": "test.run", "risk": "low"})["decision"] == "escalate_to_human"
