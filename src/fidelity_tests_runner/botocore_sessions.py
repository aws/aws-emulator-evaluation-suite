"""The process's botocore sessions, each used under its lock: ``MODELS`` reads, ``CLIENTS`` builds.

A cold session re-parses models under the GIL every other thread waits on. No client is built from
``MODELS``, because a client edits its session's cached model (S3's ``requestUri`` loses a label).
"""

import threading
from typing import Any, Protocol

import botocore.session
from botocore.client import BaseClient
from botocore.model import ServiceModel
from botocore.paginate import PaginatorModel


class ClientFactory(Protocol):
    """What builds a caller's clients; one shared by threads must serialize ``create_client``."""

    def create_client(self, *args: Any, **kwargs: Any) -> BaseClient: ...


class SharedSession:
    """One botocore session, used by one thread at a time."""

    def __init__(self) -> None:
        self._session = botocore.session.get_session()
        self._lock = threading.Lock()

    def create_client(self, *args: Any, **kwargs: Any) -> BaseClient:
        """:meth:`botocore.session.Session.create_client`, never two at once."""
        with self._lock:
            return self._session.create_client(*args, **kwargs)

    def get_available_services(self) -> list[str]:
        """Every client name the session's models define."""
        with self._lock:
            return list(self._session.get_available_services())

    def get_service_model(self, service: str) -> ServiceModel:
        """The parsed model of ``service``."""
        with self._lock:
            return self._session.get_service_model(service)

    def get_paginator_model(self, service: str) -> PaginatorModel:
        """The paginators of ``service``; raises ``DataNotFoundError`` for a service with none."""
        with self._lock:
            return self._session.get_paginator_model(service)

    def load_service_model(self, service: str, type_name: str) -> dict:
        """The raw model file ``type_name`` (``service-2``, ``waiters-2``) of ``service``."""
        with self._lock:
            return self._session.get_component("data_loader").load_service_model(service, type_name)

    def load_data(self, name: str) -> dict:
        """A raw botocore data file, such as ``endpoints``."""
        with self._lock:
            return self._session.get_component("data_loader").load_data(name)


#: Model lookups only: no client is ever built from it, so its models stay as botocore ships them.
MODELS = SharedSession()

#: Every wire client: per-client endpoint, region, credentials, config and event handlers.
CLIENTS = SharedSession()
