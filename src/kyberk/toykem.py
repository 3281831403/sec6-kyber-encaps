"""Toy ML-KEM style key encapsulation over R_q = Z_q[x]/(x^16 + 1).

Parameters: n = 16, k = 2, q = 3329, eta = 2, two byte messages.  Keys,
ciphertexts and shared secrets are all deterministic functions of their
inputs, and a failed re-encryption check yields the implicit rejection key
derived from the stored rejection seed.
"""

from __future__ import annotations

import hashlib

_N = 16
_K = 2
_Q = 3329
_ETA = 2
_POLY_BYTES = _N * 2
_U_BYTES = _K * _POLY_BYTES
_V_BITS = 4
_V_BYTES = _N * _V_BITS // 8
_CT_BYTES = _U_BYTES + _V_BYTES
_RHO_BYTES = 32
_PK_BYTES = _U_BYTES + _RHO_BYTES
_SK_BYTES = _POLY_BYTES * _K + _PK_BYTES + 32 + 32
_MESSAGE_BYTES = _N // 8
_ERROR = "invalid kyber input"
_DOMAIN = b"kyber-kdf"
_HALF = (_Q + 1) // 2


def _is_bytes(value):
    return isinstance(value, (bytes, bytearray))


def _shake(seed, length):
    return hashlib.shake_256(seed).digest(length)


def _poly_from_bytes(raw, count=_N):
    values = []
    for index in range(count):
        chunk = int.from_bytes(raw[2 * index:2 * index + 2], "little")
        values.append(chunk % _Q)
    return values


def _poly_to_bytes(poly):
    return b"".join((value % _Q).to_bytes(2, "little") for value in poly)


def _add(left, right):
    return [(a + b) % _Q for a, b in zip(left, right)]


def _sub(left, right):
    return [(a - b) % _Q for a, b in zip(left, right)]


def _mul(left, right):
    out = [0] * _N
    for i, a in enumerate(left):
        for j, b in enumerate(right):
            product = a * b
            if i + j < _N:
                out[i + j] += product
            else:
                # x^_N = -1 in R_q, so the wrapped term carries a minus sign.
                out[i + j - _N] -= product
    return [value % _Q for value in out]


def _dot(left, right):
    acc = [0] * _N
    for a, b in zip(left, right):
        acc = _add(acc, _mul(a, b))
    return acc


def _sample_noise(seed, counter):
    raw = _shake(bytes(seed) + bytes([counter]), _N)
    return [byte % (2 * _ETA + 1) - _ETA for byte in raw]


def _sample_matrix(rho):
    matrix = []
    for i in range(_K):
        row = []
        for j in range(_K):
            row.append(
                _poly_from_bytes(
                    _shake(bytes(rho) + bytes([i, j]), 2 * _N),
                )
            )
        matrix.append(row)
    return matrix


def _compress_message(message):
    if not _is_bytes(message) or len(message) != _MESSAGE_BYTES:
        raise ValueError(_ERROR)
    bits = []
    for byte in bytes(message):
        # High bit of each byte is written first.
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return [bit * _HALF for bit in bits]


def _decompress_message(poly):
    bits = []
    for value in poly:
        distance = min(value % _Q, _Q - value % _Q)
        bits.append(1 if distance > _Q // 4 else 0)
    out = bytearray(_MESSAGE_BYTES)
    for index, bit in enumerate(bits):
        if bit:
            # Bits arrive high-first; mirror the encoding bit order.
            out[index // 8] |= 1 << (7 - (index % 8))
    return bytes(out)


def _compress_v(poly):
    bits = 0
    for index, value in enumerate(poly):
        # Round to the nearest of 16 levels rather than truncating.
        scaled = ((16 * (value % _Q) + _Q // 2) // _Q) % 16
        bits |= scaled << (index * _V_BITS)
    return bits.to_bytes(_V_BYTES, "little")


def _decompress_v(raw):
    bits = int.from_bytes(raw, "little")
    return [
        ((bits >> (index * _V_BITS)) & 0x0F) * _Q // 16 for index in range(_N)
    ]


def keygen(seed):
    """Return a deterministic encapsulation key and decapsulation key."""
    if not _is_bytes(seed) or len(seed) != 32:
        raise ValueError(_ERROR)
    material = _shake(bytes(seed), 96)
    rho = material[:32]
    sigma = material[32:64]
    matrix = _sample_matrix(rho)
    secret = [_sample_noise(sigma, index) for index in range(_K)]
    error = [_sample_noise(sigma, 0x40 + index) for index in range(_K)]
    public = []
    for i in range(_K):
        acc = _dot(matrix[i], secret)
        public.append(_add(acc, error[i]))
    pk = b"".join(_poly_to_bytes(poly) for poly in public) + bytes(rho)
    sk = (
        b"".join(_poly_to_bytes(poly) for poly in secret)
        + pk
        + hashlib.sha256(pk).digest()
        + _shake(bytes(seed) + b"z", 32)
    )
    return pk, sk


def _parse_pk(pk):
    if not _is_bytes(pk) or len(pk) != _PK_BYTES:
        raise ValueError(_ERROR)
    raw = bytes(pk)
    public = [
        _poly_from_bytes(raw[index * _POLY_BYTES:(index + 1) * _POLY_BYTES])
        for index in range(_K)
    ]
    rho = raw[_U_BYTES:]
    return public, rho


def _kdf(message, digest):
    return hashlib.sha256(_DOMAIN + bytes(message) + bytes(digest)).digest()


def _rejection_key(rejection_seed, digest):
    """Implicit rejection key from the stored seed and ciphertext digest.

    No bytes from the recovered message enter this derivation, so a
    tampered ciphertext can never yield the untampered shared secret.
    """
    return hashlib.sha256(
        _DOMAIN + bytes(rejection_seed) + bytes(digest) + bytes(digest)
    ).digest()


def _encapsulate(pk, message):
    public, rho = _parse_pk(pk)
    matrix = _sample_matrix(rho)
    coins = hashlib.sha256(b"kyber-coins" + bytes(message)).digest()
    r = [_sample_noise(coins, index) for index in range(_K)]
    e1 = [_sample_noise(coins, 0x20 + index) for index in range(_K)]
    e2 = _sample_noise(coins, 0x30)
    u = []
    for i in range(_K):
        acc = [0] * _N
        for j in range(_K):
            acc = _add(acc, _mul(matrix[j][i], r[j]))
        u.append(_add(acc, e1[i]))
    v = _add(_dot(public, r), e2)
    v = _add(v, _compress_message(message))
    ct = b"".join(_poly_to_bytes(poly) for poly in u) + _compress_v(v)
    return ct


def encapsulate(pk, message):
    """Return ``(ciphertext, shared_secret)`` for the given message."""
    if not _is_bytes(message) or len(message) != _MESSAGE_BYTES:
        raise ValueError(_ERROR)
    ciphertext = _encapsulate(pk, message)
    key = _kdf(message, hashlib.sha256(ciphertext).digest())
    return ciphertext, key


def decapsulate(sk, ciphertext):
    """Return the shared secret or the implicit rejection key."""
    if not _is_bytes(sk) or len(sk) != _SK_BYTES:
        raise ValueError(_ERROR)
    if not _is_bytes(ciphertext) or len(ciphertext) != _CT_BYTES:
        raise ValueError(_ERROR)
    raw_sk = bytes(sk)
    raw_ct = bytes(ciphertext)
    secret = [
        _poly_from_bytes(raw_sk[index * _POLY_BYTES:(index + 1) * _POLY_BYTES])
        for index in range(_K)
    ]
    pk = raw_sk[_POLY_BYTES * _K:_POLY_BYTES * _K + _PK_BYTES]
    stored_digest = raw_sk[_POLY_BYTES * _K + _PK_BYTES:_POLY_BYTES * _K + _PK_BYTES + 32]
    rejection = raw_sk[-32:]
    # The embedded public key digest must match; a rewritten sk is rejected.
    if hashlib.sha256(pk).digest() != stored_digest:
        raise ValueError(_ERROR)
    public, rho = _parse_pk(pk)
    u = [
        _poly_from_bytes(raw_ct[index * _POLY_BYTES:(index + 1) * _POLY_BYTES])
        for index in range(_K)
    ]
    v = _decompress_v(raw_ct[_U_BYTES:])
    inner = [0] * _N
    for i in range(_K):
        inner = _add(inner, _mul(secret[i], u[i]))
    message = _decompress_message(_sub(v, inner))
    digest = hashlib.sha256(raw_ct).digest()
    if _encapsulate(pk, message) != raw_ct:
        # Implicit rejection: derive from the rejection seed, an empty
        # message and the ciphertext digest, never from the recovered message.
        return _rejection_key(rejection, digest)
    return _kdf(message, digest)