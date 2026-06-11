import os
import hashlib
import struct

HASH_LEN = 32


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def mgf1(seed: bytes, length: int) -> bytes:
    """Mask Generation Function baseada em SHA-256 (RFC 2437)."""
    output = b''
    counter = 0
    while len(output) < length:
        c = struct.pack('>I', counter)
        output += sha256(seed + c)
        counter += 1
    return output[:length]


def oaep_pad(msg: bytes, n_bytes: int, label: bytes = b'') -> bytes:
    """
    Estrutura do bloco OAEP (RFC 3447):
    EM = 0x00 || maskedSeed (hLen) || maskedDB (k - hLen - 1)

    DB  = lHash || PS (zeros) || 0x01 || msg
    """
    k = n_bytes
    l_hash = sha256(label)
    ps = b'\x00' * (k - len(msg) - 2 * HASH_LEN - 2)
    db = l_hash + ps + b'\x01' + msg

    seed = os.urandom(HASH_LEN)
    db_mask = mgf1(seed, k - HASH_LEN - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))

    seed_mask = mgf1(masked_db, HASH_LEN)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))

    return b'\x00' + masked_seed + masked_db


def oaep_unpad(em: bytes, n_bytes: int, label: bytes = b'') -> bytes:
    k = n_bytes
    l_hash = sha256(label)

    _, masked_seed, masked_db = em[0:1], em[1:HASH_LEN+1], em[HASH_LEN+1:]

    seed_mask = mgf1(masked_db, HASH_LEN)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))

    db_mask = mgf1(seed, k - HASH_LEN - 1)
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask))

    if db[:HASH_LEN] != l_hash:
        raise ValueError("OAEP: lHash inválido — mensagem corrompida ou chave errada")

    sep = db.index(b'\x01', HASH_LEN)
    return db[sep + 1:]
