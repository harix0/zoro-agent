from zoro.scope import in_scope, in_scope_url

SCOPE = [
    "127.0.0.1",
    "192.168.56.0/24",
    "lab.local",
    "::1",
    "2001:db8::/32",
]


def test_allowed():
    for t in [
        "127.0.0.1",
        "192.168.56.10",
        "LAB.local",
        "lab.local",
        "::1",
        "2001:db8::5",
        " 127.0.0.1 ",
    ]:
        assert in_scope(t, SCOPE), t


def test_refused():
    for t in [
        "8.8.8.8",
        "evil.lab.local",
        "lab.local.evil.com",
        "-iL",
        "127.0.0.1 8.8.8.8",
        "192.168.56.0/24",
        "http://lab.local",
        "2001:db9::1",
        "",
        "localhost",
    ]:
        assert not in_scope(t, SCOPE), t


def test_ipv6_scope():
    assert in_scope("::1", ["::1"])
    assert in_scope("fe80::1", ["fe80::/10"])
    assert not in_scope("fe80::1", ["::1"])


def test_url_scope():
    assert in_scope_url("http://lab.local/", SCOPE)
    assert in_scope_url("https://lab.local:8443/path?q=1", SCOPE)
    assert in_scope_url("http://127.0.0.1:8000/x", SCOPE)
    for url in [
        "https://8.8.8.8/",
        "ftp://lab.local/",
        "http://lab.local.evil.com/",
        "http://lab.local:99999/",
        "javascript:alert(1)",
        "not a url",
    ]:
        assert not in_scope_url(url, SCOPE), url
