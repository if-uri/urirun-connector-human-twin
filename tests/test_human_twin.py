from urirun_connector_human_twin import core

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
