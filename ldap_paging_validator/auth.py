"""Connection and staged SASL bind session management."""

from __future__ import annotations

import time
from itertools import count

from .bounded import BoundedLRUCache
from .errors import AuthStateError
from .models import AuthStage, BindSession, Connection, ResourceLimits


class AuthManager:
    """Tracks physical connections and every bind/SASL generation."""

    def __init__(
        self,
        limits: ResourceLimits | None = None,
        clock=time.monotonic,
    ) -> None:
        self.limits = limits or ResourceLimits()
        self.clock = clock
        self.connections = BoundedLRUCache(
            self.limits.connection_max_entries,
            self.limits.connection_max_bytes,
            name="connections",
            weight_fn=lambda _key, value: value.memory_size(),
        )
        self.sessions = BoundedLRUCache(
            self.limits.bind_max_entries,
            self.limits.bind_max_bytes,
            name="bind-sessions",
            weight_fn=lambda _key, value: value.memory_size(),
        )
        self._connection_ids = count(1)
        self._bind_ids = count(1)
        self._auth_epochs = count(1)

    def open_connection(self, replica_id: str, endpoint: str | None = None) -> Connection:
        connection_number = next(self._connection_ids)
        connection_id = f"conn-{connection_number:06d}"
        connection = Connection(
            connection_id=connection_id,
            replica_id=replica_id,
            endpoint=endpoint or f"ldap://{replica_id}.directory.example:389",
            generation=connection_number,
            created_at=self.clock(),
        )
        self.connections.put(connection_id, connection)
        return connection

    def get_connection(self, connection_id: str) -> Connection:
        connection = self.connections.get(connection_id)
        if connection is None:
            raise AuthStateError(
                f"connection {connection_id} is unknown or evicted",
                details={"connection_id": connection_id},
            )
        return connection

    def simple_bind(
        self,
        connection: Connection,
        principal: str,
        *,
        valid: bool = True,
        credential_generation: int = 1,
    ) -> BindSession:
        if connection.closed:
            raise AuthStateError("cannot bind on a closed connection")
        if not valid:
            raise AuthStateError(f"simple bind rejected for {principal}")
        self._supersede_current(connection)
        auth_epoch = next(self._auth_epochs)
        connection.bind_epoch = auth_epoch
        bind_id = f"bind-{next(self._bind_ids):06d}"
        now = self.clock()
        session = BindSession(
            bind_id=bind_id,
            connection_id=connection.connection_id,
            principal=principal,
            mechanism="SIMPLE",
            auth_epoch=auth_epoch,
            stage=AuthStage.BOUND,
            created_at=now,
            updated_at=now,
            active=True,
            credential_generation=credential_generation,
        )
        self.sessions.put(bind_id, session)
        connection.current_bind_id = bind_id
        connection.pending_bind_id = None
        self.connections.put(connection.connection_id, connection)
        return session

    def begin_sasl(
        self,
        connection: Connection,
        principal: str,
        *,
        mechanism: str = "SCRAM-SHA-256",
        steps: int = 2,
    ) -> BindSession:
        if connection.closed:
            raise AuthStateError("cannot start SASL on a closed connection")
        if steps < 1 or steps > 8:
            raise ValueError("SASL step count must be between 1 and 8")
        auth_epoch = next(self._auth_epochs)
        connection.bind_epoch = auth_epoch
        bind_id = f"bind-{next(self._bind_ids):06d}"
        now = self.clock()
        session = BindSession(
            bind_id=bind_id,
            connection_id=connection.connection_id,
            principal=principal,
            mechanism=mechanism,
            auth_epoch=auth_epoch,
            stage=AuthStage.SASL_IN_PROGRESS,
            created_at=now,
            updated_at=now,
            sasl_step=1,
            challenge=f"{mechanism}-challenge-1",
            active=True,
        )
        self.sessions.put(bind_id, session)
        connection.pending_bind_id = bind_id
        self.connections.put(connection.connection_id, connection)
        return session

    def continue_sasl(self, bind_id: str, response: str | None = None) -> BindSession:
        session = self.sessions.get(bind_id)
        if session is None:
            raise AuthStateError(f"SASL bind {bind_id} is unknown or evicted")
        if session.stage is not AuthStage.SASL_IN_PROGRESS:
            raise AuthStateError(
                f"SASL bind {bind_id} is not in progress: {session.stage.value}"
            )
        session.sasl_step += 1
        session.updated_at = self.clock()
        session.challenge = f"{session.mechanism}-challenge-{session.sasl_step}"
        self.sessions.put(bind_id, session)
        return session

    def complete_sasl(
        self,
        bind_id: str,
        *,
        principal: str | None = None,
        valid: bool = True,
        credential_generation: int = 1,
    ) -> BindSession:
        session = self.sessions.get(bind_id)
        if session is None:
            raise AuthStateError(f"SASL bind {bind_id} is unknown or evicted")
        if session.stage is not AuthStage.SASL_IN_PROGRESS:
            raise AuthStateError(
                f"SASL bind {bind_id} is not in progress: {session.stage.value}"
            )
        if not valid:
            session.active = False
            session.stage = AuthStage.UNBOUND
            session.updated_at = self.clock()
            self.sessions.put(bind_id, session)
            connection = self.connections.get(session.connection_id)
            if connection is not None and connection.pending_bind_id == bind_id:
                connection.pending_bind_id = None
                self.connections.put(connection.connection_id, connection)
            raise AuthStateError(f"SASL authentication rejected for {session.principal}")
        if principal:
            session.principal = principal
        session.stage = AuthStage.BOUND
        session.challenge = None
        session.active = True
        session.credential_generation = credential_generation
        session.updated_at = self.clock()
        self.sessions.put(bind_id, session)

        connection = self.connections.get(session.connection_id)
        if connection is not None:
            self._supersede_current(connection, replacement_id=bind_id)
            connection.current_bind_id = bind_id
            connection.pending_bind_id = None
            self.connections.put(connection.connection_id, connection)
        return session

    def bound_session(self, connection: Connection) -> BindSession:
        if connection.closed:
            raise AuthStateError("connection is closed")
        bind_id = connection.current_bind_id
        if not bind_id:
            raise AuthStateError("connection has no completed bind session")
        session = self.sessions.get(bind_id)
        if session is None:
            raise AuthStateError(f"bound session {bind_id} was evicted")
        if not session.active or session.stage is not AuthStage.BOUND:
            raise AuthStateError(
                f"session {bind_id} is not bound: {session.stage.value}"
            )
        if session.connection_id != connection.connection_id:
            raise AuthStateError("bind session belongs to another connection")
        return session

    def close_connection(self, connection_id: str) -> None:
        connection = self.connections.get(connection_id)
        if connection is None:
            return
        connection.closed = True
        connection.state = "closed"
        if connection.current_bind_id:
            session = self.sessions.get(connection.current_bind_id)
            if session is not None:
                session.active = False
                session.stage = AuthStage.UNBOUND
                self.sessions.put(session.bind_id, session)
        self.connections.put(connection_id, connection)

    def _supersede_current(
        self,
        connection: Connection,
        *,
        replacement_id: str | None = None,
    ) -> None:
        old_id = connection.current_bind_id
        if not old_id or old_id == replacement_id:
            return
        old_session = self.sessions.get(old_id)
        if old_session is not None:
            old_session.active = False
            old_session.superseded_by = replacement_id
            old_session.updated_at = self.clock()
            self.sessions.put(old_id, old_session)

    def stats(self) -> dict[str, object]:
        return {
            "connections": self.connections.stats().__dict__,
            "bind_sessions": self.sessions.stats().__dict__,
        }
