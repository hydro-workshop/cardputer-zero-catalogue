"""Minimal bindings to libsodium's Ed25519 implementation."""
import ctypes
from ctypes.util import find_library
from functools import lru_cache


@lru_cache(maxsize=1)
def library():
    name = find_library("sodium")
    if name is None:
        raise RuntimeError("Install the libsodium runtime")
    sodium = ctypes.CDLL(name)
    pointer = ctypes.c_char_p
    length = ctypes.c_ulonglong
    sodium.crypto_sign_seed_keypair.argtypes = [pointer, pointer, pointer]
    sodium.crypto_sign_detached.argtypes = [pointer, ctypes.POINTER(length), pointer, length, pointer]
    sodium.crypto_sign_verify_detached.argtypes = [pointer, pointer, length, pointer]
    if sodium.sodium_init() < 0:
        raise RuntimeError("libsodium initialization failed")
    return sodium


def keypair(seed):
    if len(seed) != 32:
        raise ValueError("Expected a 32-byte Ed25519 seed")
    public = ctypes.create_string_buffer(32)
    secret = ctypes.create_string_buffer(64)
    if library().crypto_sign_seed_keypair(public, secret, seed) != 0:
        raise RuntimeError("Ed25519 key derivation failed")
    return public.raw, secret


def sign(data, seed):
    public, secret = keypair(seed)
    signature = ctypes.create_string_buffer(64)
    if library().crypto_sign_detached(signature, None, data, len(data), secret) != 0:
        raise RuntimeError("Ed25519 signing failed")
    return public, signature.raw


def verify(data, signature, public):
    return (len(signature) == 64 and len(public) == 32
            and library().crypto_sign_verify_detached(signature, data, len(data), public) == 0)
