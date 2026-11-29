"""Use AnyRouter's browser login and refresh-cookie authentication."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from utils.browser import login_with_email_form, navigate_login_page, save_login_screenshot
from utils.session_cache import RefreshCookie, SessionCache

if TYPE_CHECKING:
	from playwright.async_api import APIRequestContext, APIResponse, Page, Response

	from utils.config import AccountConfig, ProviderConfig

REFRESH_COOKIE = 'new_api_refresh'
REFRESH_COOKIE_PATH = '/api/user/auth'
REFRESH_PATH = f'{REFRESH_COOKIE_PATH}/refresh'
LOGIN_API_PATH = '/api/user/login'
EXPIRED_SESSION_CODES = {'AUTH_UNAUTHORIZED', 'AUTH_TOKEN_EXPIRED', 'AUTH_SESSION_REVOKED'}


class AnyRouterError(Exception):
	"""A safe-to-log authentication or API error."""


@dataclass(frozen=True)
class AccessSession:
	token: str = field(repr=False)
	user: dict = field(repr=False)


async def response_data(response: Response | APIResponse) -> dict:
	try:
		payload = await response.json()
	except ValueError:
		return {}
	return payload if isinstance(payload, dict) else {}


async def request_anyrouter(
	request: APIRequestContext, method: str, origin: str, path: str, *, token: str | None = None
) -> tuple[int, dict]:
	if not path.startswith('/') or path.startswith('//'):
		raise AnyRouterError('Invalid AnyRouter API path')
	headers = {'Origin': origin, 'Referer': f'{origin}/', 'Accept': 'application/json'}
	if token:
		headers['Authorization'] = f'Bearer {token}'
	response = await request.fetch(f'{origin}{path}', method=method, headers=headers, max_redirects=0, timeout=30_000)
	try:
		return response.status, await response_data(response)
	finally:
		await response.dispose()


def _read_access_session(status: int, payload: dict) -> AccessSession | None:
	data = payload.get('data')
	if status != 200 or payload.get('success') is not True or not isinstance(data, dict):
		return None
	token, user, expires = data.get('access_token'), data.get('user'), data.get('access_expires_at')
	if (
		data.get('token_type') == 'Bearer'
		and isinstance(token, str)
		and token
		and isinstance(user, dict)
		and type(user.get('id')) is int
		and user['id'] > 0
		and isinstance(expires, (int, float))
		and expires > time.time()
	):
		return AccessSession(token, user)
	return None


def _check_account(session: AccessSession, account: AccountConfig, *, configured_cookie: bool = False) -> None:
	if account.api_user:
		matches = str(session.user['id']) == str(account.api_user).strip()
	elif configured_cookie and account.email:
		matches = account.email.strip().casefold() in {
			str(session.user.get(key, '')).casefold() for key in ('username', 'email')
		}
	else:
		matches = True
	if not matches:
		raise AnyRouterError('The AnyRouter session does not match the configured account')


async def _save_refresh_cookie(page: Page, origin: str, cache: SessionCache | None) -> None:
	if cache is None:
		return
	for cookie in await page.context.cookies([f'{origin}{REFRESH_PATH}']):
		if cookie['name'] == REFRESH_COOKIE and cookie['path'] == REFRESH_COOKIE_PATH:
			refresh_cookie = RefreshCookie(cookie['value'], cookie['expires'])
			if refresh_cookie.is_current():
				cache.save(refresh_cookie)
				return
	print('[WARN] AnyRouter did not provide a refresh cookie to save')


async def authenticate_anyrouter(
	page: Page,
	account: AccountConfig,
	provider: ProviderConfig,
	account_name: str,
	timeout_ms: int,
	configured_refresh: str | None,
) -> AccessSession:
	origin = provider.domain.rstrip('/')
	site = urlsplit(origin)
	if site.scheme != 'https' or not site.hostname or site.username or site.path or site.query or site.fragment:
		raise AnyRouterError('AnyRouter requires an HTTPS origin as its domain')
	identity = json.dumps(
		[
			origin,
			account.email,
			account.api_user,
			configured_refresh if not (account.email or account.api_user) else None,
		]
	)
	cache = SessionCache.for_account(identity) if provider.persist_profile else None
	cached_cookie = cache.load() if cache else None
	input_cookie = RefreshCookie(configured_refresh) if configured_refresh else None
	if not (cached_cookie or input_cookie or account.has_login_credentials()):
		raise AnyRouterError(
			f'Configure email/password or a current {REFRESH_COOKIE} cookie; legacy session is unsupported'
		)

	if not provider.login_path.startswith('/') or provider.login_path.startswith('//'):
		raise AnyRouterError('Invalid AnyRouter login path')
	await navigate_login_page(
		page, f'{origin}{provider.login_path}', timeout_ms, provider=provider.name, account_name=account_name
	)
	if urlsplit(page.url)[:2] != site[:2]:
		raise AnyRouterError('AnyRouter login page redirected to an unexpected origin')

	candidates = [(cached_cookie, False), (input_cookie, True)]
	for cookie, from_config in candidates:
		if cookie is None or (from_config and cached_cookie and cookie.value == cached_cookie.value):
			continue
		await page.context.add_cookies(
			[
				{
					'name': REFRESH_COOKIE,
					'value': cookie.value,
					'domain': site.hostname,
					'path': REFRESH_COOKIE_PATH,
					'expires': cookie.expires,
					'httpOnly': True,
					'secure': True,
					'sameSite': 'Strict',
				}
			]
		)
		status, payload = await request_anyrouter(page.request, 'POST', origin, REFRESH_PATH)
		if status == 401 and payload.get('code') in EXPIRED_SESSION_CODES:
			print(f'[INFO] {account_name}: AnyRouter refresh cookie expired or was revoked')
			await page.context.clear_cookies(name=REFRESH_COOKIE)
			if not from_config and cache:
				cache.clear()
			continue
		session = _read_access_session(status, payload)
		if session is None:
			raise AnyRouterError(f'AnyRouter session refresh not verified (HTTP {status}); password was not submitted')
		_check_account(session, account, configured_cookie=from_config)
		await _save_refresh_cookie(page, origin, cache)
		print(f'[SUCCESS] {account_name}: AnyRouter session restored from cookie')
		return session

	if not account.email or not account.password:
		raise AnyRouterError('AnyRouter refresh cookie expired; configure email/password to sign in again')

	def is_login_response(response: Response) -> bool:
		url = urlsplit(response.url)
		return url[:2] == site[:2] and url.path == LOGIN_API_PATH and response.request.method == 'POST'

	print(f'[AUTH] {account_name}: Signing in to AnyRouter with email/password')
	await save_login_screenshot(page, provider.name, account_name, 'before-email-login')
	async with page.expect_response(is_login_response, timeout=timeout_ms) as login_response:
		await login_with_email_form(
			page,
			account.email,
			account.password,
			timeout_ms,
			provider=provider.name,
			account_name=account_name,
			wait_for_console=False,
		)
	response = await login_response.value
	payload = await response_data(response)
	session = _read_access_session(response.status, payload)
	if session is None:
		data = payload.get('data')
		if isinstance(data, dict) and (data.get('flow_token') or data.get('need_2fa')):
			raise AnyRouterError('AnyRouter requires additional verification; finish signing in manually')
		raise AnyRouterError(f'AnyRouter password login not verified (HTTP {response.status})')
	_check_account(session, account)
	await _save_refresh_cookie(page, origin, cache)
	print(f'[SUCCESS] {account_name}: AnyRouter password login verified')
	return session
