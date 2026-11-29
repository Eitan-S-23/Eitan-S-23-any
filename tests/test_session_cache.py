import time

from cryptography.fernet import Fernet

from utils import session_cache
from utils.session_cache import RefreshCookie, SessionCache


def test_cookie_cache_is_encrypted_and_isolated_per_account(monkeypatch, tmp_path):
	monkeypatch.setattr(session_cache, 'CACHE_DIR', tmp_path / 'sessions')
	monkeypatch.setenv('CHECKIN_SESSION_CACHE_KEY', Fernet.generate_key().decode())
	first_account = SessionCache.for_account('anyrouter / account 1')
	second_account = SessionCache.for_account('anyrouter / account 2')
	assert first_account and second_account
	cookie = RefreshCookie('sensitive-refresh-cookie', time.time() + 600)
	first_account.save(cookie)
	assert first_account.load() == cookie
	assert second_account.load() is None
	ciphertext = first_account.path.read_bytes()
	assert cookie.value.encode() not in ciphertext
	assert not session_cache.CACHE_DIR.with_suffix('.key').exists()
	second_account.path.write_bytes(ciphertext)
	assert second_account.load() is None


def test_cookie_cache_rejects_expiry_and_corruption(monkeypatch, tmp_path):
	monkeypatch.setattr(session_cache, 'CACHE_DIR', tmp_path / 'sessions')
	monkeypatch.delenv('GITHUB_ACTIONS', raising=False)
	monkeypatch.delenv('CHECKIN_SESSION_CACHE_KEY', raising=False)
	cache = SessionCache.for_account('anyrouter / test')
	assert cache
	key_path = session_cache.CACHE_DIR.with_suffix('.key')
	assert key_path.stat().st_mode & 0o777 == 0o600
	cache.save(RefreshCookie('old-refresh-cookie', time.time() - 1))
	assert cache.load() is None
	cache.path.write_bytes(b'bad cache')
	assert cache.load() is None


def test_actions_requires_configured_key(monkeypatch, tmp_path):
	monkeypatch.setattr(session_cache, 'CACHE_DIR', tmp_path / 'sessions')
	monkeypatch.setenv('GITHUB_ACTIONS', 'true')
	monkeypatch.delenv('CHECKIN_SESSION_CACHE_KEY', raising=False)
	assert SessionCache.for_account('anyrouter / test') is None
	assert not session_cache.CACHE_DIR.with_suffix('.key').exists()
