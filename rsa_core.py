import os
import struct
from oaep import oaep_pad, oaep_unpad, HASH_LEN


def is_prime(n, rounds=40):
    """Teste de primalidade Miller-Rabin."""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    for _ in range(rounds):
        a = 2 + int.from_bytes(os.urandom(8), 'big') % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits=512):
    while True:
        n = int.from_bytes(os.urandom(bits // 8), 'big') | (1 << bits - 1) | 1
        if is_prime(n):
            return n


def extended_gcd(a, b):
    """Algoritmo de Euclides estendido — retorna (g, x, y) com g = a*x + b*y."""
    if b == 0:
        return a, 1, 0
    g, x, y = extended_gcd(b, a % b)
    return g, y, x - (a // b) * y


def mod_inverse(e, phi):
    _, x, _ = extended_gcd(e, phi)
    return x % phi


def gen_keys(bits=1024):
    print("[*] Gerando primos... (pode demorar alguns segundos)")
    p, q = gen_prime(bits // 2), gen_prime(bits // 2)
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    d = mod_inverse(e, phi)
    return (n, e), (n, d)


def encrypt(pub, msg: bytes) -> bytes:
    """RSA-OAEP: cifra a mensagem com a chave pública.
    Suporta chunking automático para mensagens longas.
    """
    n, e = pub
    k = (n.bit_length() + 7) // 8

    # Chunking: 8 bytes de metadados (total_chunks + indice) por bloco
    payload_per_chunk = k - 2 * HASH_LEN - 2 - 8
    chunks = [msg[i:i+payload_per_chunk]
              for i in range(0, len(msg), payload_per_chunk)]

    output = b''
    for i, chunk in enumerate(chunks):
        # Metadados: total de chunks + indice deste chunk (4 bytes cada, big-endian)
        plaintext = struct.pack('>II', len(chunks), i) + chunk
        padded = oaep_pad(plaintext, k)
        m = int.from_bytes(padded, 'big')
        c = pow(m, e, n)
        output += c.to_bytes(k, 'big')
    return output


def decrypt(priv, ct: bytes) -> bytes:
    """RSA-OAEP: decifra o ciphertext com a chave privada.
    Suporta chunking automático para mensagens longas.
    """
    n, d = priv
    k = (n.bit_length() + 7) // 8

    # Divide o ciphertext em blocos de k bytes
    blocks = [ct[i:i+k] for i in range(0, len(ct), k)]

    decoded = []
    for block in blocks:
        c = int.from_bytes(block, 'big')
        m = pow(c, d, n)
        padded = m.to_bytes(k, 'big')
        plaintext = oaep_unpad(padded, k)
        # Metadados: total e indice
        total, idx = struct.unpack('>II', plaintext[:8])
        decoded.append((idx, plaintext[8:]))

    # Ordena por indice e concatena
    decoded.sort(key=lambda x: x[0])
    return b''.join(part for _, part in decoded)
