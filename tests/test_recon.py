import pytest

from labtk import recon


@pytest.mark.parametrize("name", ["orionlab-secure-login.test", "update-check.orionlab-secure-login.test", "0rionlab.test", "orion1ab-sso.test"])
def test_lookalike_true(name):
    assert recon.is_lookalike(name)


@pytest.mark.parametrize("name", ["orionlab.test", "hb.orionlab.test", "www.orionlab.test", "example.test", "paste.example-forum.test"])
def test_lookalike_false(name):
    assert not recon.is_lookalike(name)


def test_domain_age_is_relative_to_as_of():
    assert recon.domain_age_days("2026-06-08") == 2


def test_playbook_flags_recent_lookalike_as_inference():
    events = recon.run_playbook()
    inf = [e for e in events if e["lab"]["evidence_type"] == "inference"]
    assert any(e["lab"]["record"] == "lookalike_inference" for e in inf)
    assert all(e["lab"]["domain"] != "orionlab.test" for e in inf)
