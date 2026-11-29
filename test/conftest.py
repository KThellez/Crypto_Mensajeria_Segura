import pytest

from client import cli


@pytest.fixture(autouse=True)
def _no_tls_verify_in_tests(monkeypatch):
    """
    Las pruebas reemplazan httpx2 por TestClient, que no acepta el argumento `verify`.
    Si existe certs/cert.pem o se definió SSL_CERT_FILE, el cliente lo pasaría y
    fallaría con TypeError, así que en las pruebas se desactiva.
    """
    monkeypatch.setattr(cli, "SSL_CERT_FILE", None)
