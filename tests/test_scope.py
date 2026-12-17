import pytest

from kavra.core.scope import Scope, ScopeError, normalize_target


def test_exact_and_wildcard_hosts():
    scope = Scope(hosts=["app.example.com", "*.example.org"], allow_private=True)
    assert scope.host_allowed("app.example.com")
    assert scope.host_allowed("api.example.org")
    assert not scope.host_allowed("example.org")
    assert not scope.host_allowed("evil-example.com")


def test_check_url_rejects_out_of_scope():
    scope = Scope(hosts=["example.com"], allow_private=True)
    assert scope.check_url("https://example.com/login")
    with pytest.raises(ScopeError):
        scope.check_url("https://other.com/")
    with pytest.raises(ScopeError):
        scope.check_url("ftp://example.com/")
    with pytest.raises(ScopeError):
        scope.check_url("https://example.com:22/")


def test_private_addresses_blocked_by_default():
    scope = Scope(hosts=["127.0.0.1"])
    with pytest.raises(ScopeError):
        scope.check_url("http://127.0.0.1:8080/")
    lab = Scope(hosts=["127.0.0.1"], allow_private=True)
    assert lab.check_url("http://127.0.0.1:8080/")


def test_normalize_target():
    assert normalize_target("example.com") == "https://example.com"
    assert normalize_target("http://example.com/") == "http://example.com"
