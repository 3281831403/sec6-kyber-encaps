"""Public contract tests for the toy ML-KEM encapsulation."""

from __future__ import annotations

import pytest

from kyberk import decapsulate, encapsulate, keygen

SEED = bytes(range(32))
MESSAGE = b"\x12\x34"
PK = bytes.fromhex(
    "4f0c2c010206de077201a20209025702ce05a804fb02720aa00bb104a6086107"
    "3c0ab006db031707cc0c54002b04d1062106ef02ae047d0c8305cf0b8f01ac09"
    "69f07c8840ce80024db30939882c3d5bbc9c98b3e31e4513ebd2ca9b4503cdd3"
)
CT = bytes.fromhex(
    "7707c700870aa100e1022f016c0818030a0c1f0130060e0b820a79070e025608"
    "8504080c9207ca0bdf08f307da093c097d0b590307093208380af305ce052403"
    "731255652e833833"
)
KEY = bytes.fromhex(
    "5a4f0e11a68c24a3e0eff83870c70f36f0ed12c095f05b2c0929da922f171232"
)
REJECTED = bytes.fromhex(
    "b22fdeabb656e10423dc47a923a07965fdac83e9f4068f58341475f0cf1e537a"
)


def test_public_encapsulation_known_answer() -> None:
    public, secret = keygen(SEED)
    assert public == PK
    ciphertext, key = encapsulate(PK, MESSAGE)
    assert ciphertext == CT
    assert key == KEY
    assert decapsulate(secret, CT) == KEY


def test_public_tampered_ciphertext_rejects() -> None:
    _, secret = keygen(SEED)
    tampered = bytes([CT[0] ^ 0x01]) + CT[1:]
    result = decapsulate(secret, tampered)
    assert result == REJECTED
    assert result != KEY


def test_public_ciphertext_length_is_exact() -> None:
    _, secret = keygen(SEED)
    assert len(CT) == 72
    with pytest.raises(ValueError):
        decapsulate(secret, CT[:-1])
    with pytest.raises(ValueError):
        decapsulate(secret, CT + b"\x00")


def test_public_public_key_length_is_exact() -> None:
    assert len(PK) == 96
    with pytest.raises(ValueError):
        encapsulate(PK[:-1], MESSAGE)
    with pytest.raises(ValueError):
        encapsulate(PK + b"\x00", MESSAGE)


def test_public_secret_key_integrity_is_checked() -> None:
    _, secret = keygen(SEED)
    bent = bytearray(secret)
    bent[80] ^= 0x01
    with pytest.raises(ValueError):
        decapsulate(bytes(bent), CT)
    assert decapsulate(secret, CT) == KEY