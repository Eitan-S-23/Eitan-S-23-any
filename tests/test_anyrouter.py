import asyncio
import time
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

import checkin
from utils import anyrouter, session_cache
from utils.anyrouter import REFRESH_COOKIE, REFRESH_COOKIE_PATH, REFRESH_PATH, AccessSession, AnyRouterError
from utils.browser import BrowserLoginResult
from utils.config import AccountConfig, AppConfig, load_accounts_config

ORIGIN = 'https://anyrouter.top'
LOGIN_API = f'{ORIGIN}/api/user/login?turnstile='
USER = {'id': 12345, 'username': 'example', 'email': 'example@example.com', 'quota': 500000, 'used_quota': 0}


def auth_payload(token: str) -> dict:
	return {
		'success': True,
		'data': {'access_token': token, 'token_type': 'Bearer', 'access_expires_at': time.time() + 900, 'user': USER},
	}


def mock_response(mocker, status=200, payload=None):
	return SimpleNamespace(
		status=status,
		url=LOGIN_API,
		request=SimpleNamespace(method='POST'),
		json=mocker.AsyncMock(return_value=payload),
		dispose=mocker.AsyncMock(),
	)


@pytest.fixture
def browser(mocker, monkeypatch, tmp_path):
	monkeypatch.setattr(session_cache, 'CACHE_DIR', tmp_path / 'sessions')
	monkeypatch.delenv('GITHUB_ACTIONS', raising=False)
	monkeypatch.delenv('CHECKIN_SESSION_CACHE_KEY', raising=False)
	mocker.patch.object(anyrouter, 'navigate_login_page', new_callable=mocker.AsyncMock)
	mocker.patch.object(anyrouter, 'save_login_screenshot', new_callable=mocker.AsyncMock)
	mocker.patch.object(anyrouter, 'login_with_email_form', new_callable=mocker.AsyncMock)

	def make_page(*, next_cookie='rotated-cookie', refresh=None, login=None):
		if login is None:
			login = mock_response(mocker, payload=auth_payload('login-token'))

		@asynccontextmanager
		async def expect_response(predicate, timeout):
			assert not predicate(SimpleNamespace(url='https://elsewhere.example/api/user/login', request=login.request))
			assert predicate(login)
			future = asyncio.get_running_loop().create_future()
			future.set_result(login)
			yield SimpleNamespace(value=future)

		cookie = {
			'name': REFRESH_COOKIE,
			'path': REFRESH_COOKIE_PATH,
			'value': next_cookie,
			'expires': time.time() + 3600,
		}
		return SimpleNamespace(
			url=f'{ORIGIN}/sign-in',
			context=SimpleNamespace(
				add_cookies=mocker.AsyncMock(),
				clear_cookies=mocker.AsyncMock(),
				cookies=mocker.AsyncMock(return_value=[cookie]),
			),
			request=SimpleNamespace(fetch=mocker.AsyncMock(side_effect=refresh or [])),
			expect_response=expect_response,
		)

	return make_page


@pytest.fixture
def app_config(monkeypatch):
	monkeypatch.delenv('PROVIDERS', raising=False)
	return AppConfig.load_from_env()


@pytest.fixture
def account():
	return AccountConfig(cookies=None, email=USER['email'], password='password-example')


async def test_anyrouter_reuses_cookie_and_saves_rotation(browser, app_config, account, mocker, capsys):
	provider = app_config.providers['anyrouter']
	first_page = browser(next_cookie='initial-cookie')
	assert (
		await anyrouter.authenticate_anyrouter(first_page, account, provider, 'Account', 10_000, None)
	).token == 'login-token'
	first_page.request.fetch.assert_not_awaited()
	anyrouter.login_with_email_form.assert_awaited_once()
	assert anyrouter.login_with_email_form.await_args.kwargs['wait_for_console'] is False
	assert 'password-example' not in capsys.readouterr().out

	for current_cookie, next_cookie in [('initial-cookie', 'rotated-cookie'), ('rotated-cookie', 'next-cookie')]:
		page = browser(next_cookie=next_cookie, refresh=[mock_response(mocker, payload=auth_payload('refresh-token'))])
		session = await anyrouter.authenticate_anyrouter(page, account, provider, 'Account', 10_000, None)
		assert session.token == 'refresh-token'
		seeded_cookie = page.context.add_cookies.await_args.args[0][0]
		assert seeded_cookie['value'] == current_cookie
		assert seeded_cookie['domain'] == 'anyrouter.top'
		assert seeded_cookie['path'] == '/api/user/auth'
		assert seeded_cookie['httpOnly'] and seeded_cookie['secure']
		request = page.request.fetch.await_args
		assert request.args[0] == f'{ORIGIN}{REFRESH_PATH}'
		assert request.kwargs['method'] == 'POST'
		assert request.kwargs['headers']['Origin'] == ORIGIN
		assert request.kwargs['max_redirects'] == 0
	anyrouter.login_with_email_form.assert_awaited_once()


async def test_anyrouter_rejected_cookie_logs_in_and_replaces_cache(browser, app_config, account, mocker):
	provider = app_config.providers['anyrouter']
	initial_page = browser(next_cookie='old-cookie')
	await anyrouter.authenticate_anyrouter(initial_page, account, provider, 'Account', 10_000, None)
	anyrouter.login_with_email_form.reset_mock()

	page = browser(next_cookie='new-cookie', refresh=[mock_response(mocker, 401, {'code': 'AUTH_SESSION_REVOKED'})])
	session = await anyrouter.authenticate_anyrouter(page, account, provider, 'Account', 10_000, None)
	assert session.token == 'login-token'
	assert page.context.add_cookies.await_args.args[0][0]['value'] == 'old-cookie'
	page.context.clear_cookies.assert_awaited_once_with(name=REFRESH_COOKIE)
	anyrouter.login_with_email_form.assert_awaited_once()

	new_page = browser(refresh=[mock_response(mocker, payload=auth_payload('refresh-token'))])
	await anyrouter.authenticate_anyrouter(new_page, account, provider, 'Account', 10_000, None)
	assert new_page.context.add_cookies.await_args.args[0][0]['value'] == 'new-cookie'


@pytest.mark.parametrize('status, code', [(409, 'AUTH_REFRESH_RACE'), (429, ''), (503, ''), (401, ''), (200, '')])
async def test_anyrouter_does_not_submit_password_for_unverified_refresh(
	browser, app_config, account, mocker, status, code
):
	provider = app_config.providers['anyrouter']
	page = browser(refresh=[mock_response(mocker, status, {'code': code})])
	with pytest.raises(AnyRouterError, match='password was not submitted'):
		await anyrouter.authenticate_anyrouter(page, account, provider, 'Account', 10_000, 'valid-cookie')
	anyrouter.login_with_email_form.assert_not_awaited()
	page.context.clear_cookies.assert_not_awaited()


async def test_anyrouter_does_not_accept_a_cookie_for_another_account(browser, app_config, account, mocker):
	account.email = 'different@example.com'
	page = browser(refresh=[mock_response(mocker, payload=auth_payload('refresh-token'))])
	with pytest.raises(AnyRouterError, match='does not match the configured account'):
		await anyrouter.authenticate_anyrouter(
			page, account, app_config.providers['anyrouter'], 'Account', 10_000, 'cookie'
		)
	anyrouter.login_with_email_form.assert_not_awaited()
	page.context.cookies.assert_not_awaited()


async def test_anyrouter_requires_manual_additional_verification(browser, app_config, account, mocker):
	page = browser(login=mock_response(mocker, payload={'success': True, 'data': {'flow_token': 'verification'}}))
	with pytest.raises(AnyRouterError, match='requires additional verification'):
		await anyrouter.authenticate_anyrouter(
			page, account, app_config.providers['anyrouter'], 'Account', 10_000, None
		)
	page.context.cookies.assert_not_awaited()


@pytest.mark.parametrize('enabled', [False, True])
async def test_anyrouter_uses_bearer_and_skips_site_disabled_checkin(app_config, mocker, enabled):
	profile = mock_response(mocker, payload={'success': True, 'data': USER})
	status = mock_response(mocker, payload={'success': True, 'data': {'checkin_enabled': enabled}})
	check_in = mock_response(mocker, payload={'success': True})
	request = SimpleNamespace(fetch=mocker.AsyncMock(side_effect=[profile, status, check_in, profile]))
	success, before, after = await checkin._run_anyrouter_requests(
		request, app_config.providers['anyrouter'], AccessSession('bearer-example', USER), 'Account'
	)
	assert before['quota'] == 1.0
	assert after['success'] is True
	assert success is enabled
	calls = request.fetch.await_args_list
	assert calls[0].args[0] == f'{ORIGIN}/api/user/self'
	assert calls[0].kwargs['headers']['Authorization'] == 'Bearer bearer-example'
	assert calls[1].args[0] == f'{ORIGIN}/api/status'
	assert 'Authorization' not in calls[1].kwargs['headers']
	if enabled:
		assert calls[2].args[0] == f'{ORIGIN}/api/user/checkin'
		assert calls[2].kwargs['method'] == 'POST'
		assert calls[2].kwargs['headers']['Authorization'] == 'Bearer bearer-example'
		assert 'check_in_skipped' not in after
	else:
		assert len(calls) == 2
		assert after['check_in_skipped'] == checkin.CHECK_IN_DISABLED


async def test_agentrouter_still_uses_legacy_auth(app_config, account, mocker):
	account.provider = 'agentrouter'
	credentials = mocker.patch.object(
		checkin,
		'login_with_credentials',
		new_callable=mocker.AsyncMock,
		return_value=BrowserLoginResult({'session': 'example'}, '12345'),
	)
	legacy = mocker.patch.object(checkin, 'run_check_in_requests', return_value=(True, None, None))
	modern = mocker.patch.object(checkin, 'check_in_anyrouter_account', new_callable=mocker.AsyncMock)
	assert await checkin.check_in_account(account, 0, app_config) == (True, None, None)
	credentials.assert_awaited_once()
	modern.assert_not_awaited()
	legacy.assert_called_once_with(
		{'session': 'example'},
		account,
		'Account 1',
		app_config.providers['agentrouter'],
		api_user_override='12345',
		use_proxy=True,
	)


def test_anyrouter_cookie_only_config_can_omit_api_user(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', '[{"cookies":{"new_api_refresh":"example"}}]')
	accounts = load_accounts_config()
	assert accounts and accounts[0].api_user is None
