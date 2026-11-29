"""Persist only the refresh cookie, encrypted and bound to its account."""

import base64
import hmac
import json
import os
import tempfile
import time
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

CACHE_DIR = Path('.cache/anyrouter-sessions')


@dataclass(frozen=True)
class RefreshCookie:
	value: str = field(repr=False)
	expires: float = -1

	def is_current(self) -> bool:
		return bool(self.value) and (self.expires == -1 or self.expires > time.time())


def _local_key() -> bytes:
	key_path = CACHE_DIR.with_suffix('.key')
	key_path.parent.mkdir(parents=True, exist_ok=True)
	key = Fernet.generate_key()
	try:
		with os.fdopen(os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as key_file:
			key_file.write(key)
	except FileExistsError:
		return key_path.read_bytes()
	return key


@dataclass(frozen=True)
class SessionCache:
	path: Path
	cipher: Fernet = field(repr=False)

	@classmethod
	def for_account(cls, identity: str) -> 'SessionCache | None':
		configured_key = os.getenv('CHECKIN_SESSION_CACHE_KEY', '').strip()
		if not configured_key and os.getenv('GITHUB_ACTIONS') == 'true':
			print('[INFO] Set CHECKIN_SESSION_CACHE_KEY to reuse AnyRouter sessions across workflow runs')
			return None
		try:
			key = base64.b64decode(configured_key.encode() if configured_key else _local_key(), b'-_', validate=True)
			if len(key) != 32:
				raise ValueError('Invalid session cache key length')
		except (OSError, ValueError):
			print('[WARN] AnyRouter session cache disabled: cannot load a valid encryption key')
			return None
		account = identity.encode()
		filename = hmac.digest(key, b'path:' + account, 'sha256').hex()
		cipher = Fernet(base64.urlsafe_b64encode(hmac.digest(key, b'cookie:' + account, 'sha256')))
		return cls(CACHE_DIR / f'{filename}.enc', cipher)

	def load(self) -> RefreshCookie | None:
		try:
			value, expires = json.loads(self.cipher.decrypt(self.path.read_bytes()))
			if isinstance(value, str) and type(expires) in (int, float):
				cookie = RefreshCookie(value, expires)
				if cookie.is_current():
					return cookie
		except FileNotFoundError:
			return None
		except (OSError, ValueError, TypeError, InvalidToken):
			print('[WARN] Could not read the encrypted AnyRouter session')
		return None

	def save(self, cookie: RefreshCookie) -> None:
		temporary_path = None
		try:
			self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
			with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as temporary_file:
				temporary_path = Path(temporary_file.name)
				temporary_file.write(self.cipher.encrypt(json.dumps([cookie.value, cookie.expires]).encode()))
			temporary_path.replace(self.path)
			temporary_path = None
		except OSError:
			print('[WARN] Could not save the encrypted AnyRouter session')
		finally:
			if temporary_path is not None:
				with suppress(OSError):
					temporary_path.unlink(missing_ok=True)

	def clear(self) -> None:
		try:
			self.path.unlink(missing_ok=True)
		except OSError:
			print('[WARN] Could not remove the expired AnyRouter session')
