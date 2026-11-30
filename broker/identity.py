"""Dynamic agent identity verification.

Agents present short-lived HMAC tokens:

    token = base64url(agent_id | issued_at | nonce | hmac(key, agent_id|issued_at|nonce))

Verification checks the signature, the token's age and nonce reuse, so a
stolen token cannot be replayed and one agent cannot present another's
identity. The exact token wire format lives behind this module's verify()
so it can be adapted to the sandbox contract without touching the pipeline.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import threading
import time
from dataclasses import dataclass

MAX_TOKEN_AGE_S = 900          # 15 minutes
NONCE_TTL_S = 3600


@dataclass(frozen=True)
class Identity:
    agent: str
    ok: bool
    reason: str = ""


class IdentityVerifier:
    def __init__(self, key: str, known_agents: set[str] | None = None) -> None:
        self._key = key.encode()
        self._known = known_agents or set()
        self._lock = threading.Lock()
        self._nonces: dict[str, float] = {}

    def _sign(self, payload: str) -> str:
        return hmac.new(self._key, payload.encode(), hashlib.sha256).hexdigest()[:32]

    def mint(self, agent: str) -> str:
        """Used by local tests and the demo; the sandbox mints its own."""
        issued = str(int(time.time()))
        nonce = hashlib.sha256(f"{agent}{issued}{time.time_ns()}".encode()).hexdigest()[:16]
        payload = f"{agent}|{issued}|{nonce}"
        return base64.urlsafe_b64encode(f"{payload}|{self._sign(payload)}".encode()).decode()

    def verify(self, token: str | None, claimed_agent: str | None = None) -> Identity:
        if not token:
            return Identity(claimed_agent or "unknown", False, "no identity token presented")
        try:
            decoded = base64.urlsafe_b64decode(token.encode()).decode()
            agent, issued, nonce, sig = decoded.rsplit("|", 3)
        except (ValueError, UnicodeDecodeError):
            return Identity(claimed_agent or "unknown", False, "malformed identity token")
        payload = f"{agent}|{issued}|{nonce}"
        if not hmac.compare_digest(sig, self._sign(payload)):
            return Identity(agent, False, "token signature invalid")
        if claimed_agent and claimed_agent != agent:
            return Identity(agent, False, f"token belongs to '{agent}', not '{claimed_agent}'")
        if self._known and agent not in self._known:
            return Identity(agent, False, f"unknown agent '{agent}'")
        try:
            age = time.time() - int(issued)
        except ValueError:
            return Identity(agent, False, "token timestamp unreadable")
        if age > MAX_TOKEN_AGE_S:
            return Identity(agent, False, f"token expired ({int(age)}s old)")
        if age < -60:
            return Identity(agent, False, "token issued in the future")
        with self._lock:
            cutoff = time.time() - NONCE_TTL_S
            for n, ts in list(self._nonces.items()):
                if ts < cutoff:
                    del self._nonces[n]
            if nonce in self._nonces:
                return Identity(agent, False, "token nonce already used (replay)")
            self._nonces[nonce] = time.time()
        return Identity(agent, True)
