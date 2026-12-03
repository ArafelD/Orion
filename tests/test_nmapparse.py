from labtk import nmapparse

XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/>
<address addr="10.77.10.30" addrtype="ipv4"/><hostnames><hostname name="target-legacy"/></hostnames>
<ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="LabFTPd" version="1.0"/><script id="banner" output="220 ready"/></port>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
<port protocol="tcp" portid="8080"><state state="closed"/><service name="http-proxy"/></port>
</ports></host></nmaprun>"""


def test_parse_keeps_only_open_ports_and_flags_cleartext(tmp_path):
    f = tmp_path / "nmap.xml"
    f.write_text(XML)
    events = nmapparse.parse(f)
    assert [e["destination"]["port"] for e in events] == [21, 22]
    assert events[0]["lab"]["exposure"] == ["cleartext_protocol"] and events[1]["lab"]["exposure"] == []
    assert events[0]["lab"]["service"]["banner"] == "220 ready"
