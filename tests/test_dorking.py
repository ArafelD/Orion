from oriontk import dorking
from oriontk.corpus import CORPUS


def test_parse_query_operators_and_phrases():
    terms = dorking.parse_query('site:orionlab.test intitle:"index of" -filetype:pdf "confidential"')
    assert [(t.op, t.value, t.negate) for t in terms] == [
        ("site", "orionlab.test", False), ("intitle", "index of", False),
        ("filetype", "pdf", True), (None, "confidential", False),
    ]


def test_filetype_dork_from_article():
    hits = dorking.search("site:orionlab.test filetype:pdf", CORPUS)
    assert hits and all(h["filetype"] == "pdf" for h in hits)


def test_index_of_dork_finds_exposed_directory():
    hits = dorking.search('site:orionlab.test intitle:"index of"', CORPUS)
    assert [h["id"] for h in hits] == ["doc-04"]


def test_confidential_dork():
    ids = {h["id"] for h in dorking.search('site:orionlab.test "confidential"', CORPUS)}
    assert "doc-03" in ids


def test_site_operator_matches_subdomains_but_not_suffix_tricks():
    corpus = [{"url": "https://files.orionlab.test/a", "title": "a", "content": "", "filetype": "html"},
              {"url": "https://notorionlab.test/a", "title": "b", "content": "", "filetype": "html"}]
    assert [d["title"] for d in dorking.search("site:orionlab.test", corpus)] == ["a"]


def test_negation_finds_third_party_mentions():
    hits = dorking.search('intitle:"Orion Labs" -site:orionlab.test', CORPUS)
    assert {h["id"] for h in hits} == {"doc-11", "doc-12"}


def test_playbook_emits_observation_events():
    events = dorking.run_playbook()
    assert events and all(e["lab"]["evidence_type"] == "observation" for e in events)
    assert all("T1593.002" in e["threat"]["technique"]["id"] for e in events)
