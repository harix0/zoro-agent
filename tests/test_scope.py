from zoro.scope import in_scope

SCOPE = ["127.0.0.1", "192.168.56.0/24", "lab.local"]


def test_allowed():
    for t in ["127.0.0.1", "192.168.56.10", "LAB.local"]:
        assert in_scope(t, SCOPE)


def test_refused():
    for t in ["8.8.8.8", "evil.lab.local", "-iL", "127.0.0.1 8.8.8.8",
              "192.168.56.0/24", "http://lab.local"]:
        assert not in_scope(t, SCOPE)
