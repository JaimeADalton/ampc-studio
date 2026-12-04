"""Deterministic property checks for the core, container and static assets."""
from __future__ import annotations

import random
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from ampc_studio import algorithm as a, format6 as f, service
from ampc_studio.errors import AuthenticationError, FormatError, ResourceLimitError

SEED = 20261203
RECOVERY_KEY = f.RecoveryKey()
PASSWORD = RECOVERY_KEY.text
ROOT = Path(__file__).resolve().parents[1]


def test_64_permutations_full_domain():
    rng=random.Random(SEED)
    for _ in range(64):
        keys=a._symbol_round_keys(rng.randbytes(32))
        images=[a._permute_symbol(i,keys) for i in range(256)]
        assert len(set(images))==256
        assert [a._invert_symbol(i,keys) for i in images]==list(range(256))


def test_96_matrix_identities():
    rng=random.Random(SEED+1)
    for _ in range(96):
        seed=rng.randbytes(32); value=rng.getrandbits(256)
        aa,bb,cc,dd,mod=a._matrix_coordinate_from_determinant(value,seed,32)
        assert mod==2**256 and aa%2==1
        assert (aa*dd-bb*cc)%mod==value
        assert a._recover_determinant_from_coordinate(dd,seed,32)==value


def test_48_reference_native_roundtrips():
    rng=random.Random(SEED+2)
    for i in range(48):
        mode=1+i%2; rounds=(4,12,64)[i%3]
        key,nonce,div=rng.randbytes(32),rng.randbytes(16),rng.randbytes(32)
        data=rng.randbytes((1+i%4)*(28 if mode==1 else 32))
        cipher=a.encrypt_inner(data,key,nonce,div,mode,rounds)
        assert cipher==a.encrypt_inner_python(data,key,nonce,div,mode,rounds)
        assert a.decrypt_inner(cipher,key,nonce,div,mode,rounds)==data


def test_128_bounded_headers():
    rng=random.Random(SEED+3)
    for _ in range(128):
        valid=f.HEADER.pack(f.MAGIC,6,2,1,3,65536,rng.randbytes(16),rng.randbytes(16),rng.randbytes(32),0)
        raw=bytearray(valid)
        for __ in range(rng.randrange(9)):
            raw[rng.randrange(len(raw))]=rng.randrange(256)
        if rng.randrange(3)==0: raw=raw[:rng.randrange(len(raw))]
        try: result=f.inspect_header(bytes(raw))
        except FormatError: continue
        assert result['format']=='AMPCPRO6' and not result['authenticated']


def test_128_tamper_cases_no_plaintext_publication(tmp_path):
    rng=random.Random(SEED+4)
    src=tmp_path/'source'; enc=tmp_path/'encrypted'; dst=tmp_path/'target'
    src.write_bytes(rng.randbytes(150)); dst.write_bytes(b'preserved')
    service.encrypt_file(src, enc, RECOVERY_KEY)
    valid = enc.read_bytes()
    for _ in range(128):
        mutated = bytearray(valid)
        index = rng.randrange(len(mutated))
        mutated[index] ^= 1 << rng.randrange(8)
        enc.write_bytes(mutated)
        with pytest.raises((AuthenticationError, FormatError, ResourceLimitError)):
            service.decrypt_file(enc, dst, PASSWORD, overwrite=True)
        assert dst.read_bytes() == b"preserved"
        assert not list(tmp_path.glob(".ampc-*.tmp"))


class Ids(HTMLParser):
    def __init__(self): super().__init__(); self.ids=[]
    def handle_starttag(self,tag,attrs):
        self.ids.extend(v for k,v in attrs if k=='id')


def test_frontend_ids_and_new_operations():
    assets=ROOT/'src/ampc_studio/assets'
    page=Ids();page.feed((assets/'index.html').read_text())
    assert len(page.ids)==len(set(page.ids))
    js=(assets/'app.js').read_text()
    missing=set(re.findall(r'\$\("([\w-]+)"\)',js))-set(page.ids)
    assert not missing
    for id in ('generate-password','text-dialog','progress-stats','format-hint','output-hint'):
        assert id in page.ids
    assert '"/api/recovery-key"' in js
    assert 'key_id: recoveryId' in js
    assert not {'tab-migrate', 'mode', 'profile', 'kdf'} & set(page.ids)
