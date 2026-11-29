"""Exercise actual firmware C parsers against independent encoders/hash library."""
import ctypes as C
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from Crypto.Hash import keccak
from eth_abi import encode

ROOT = Path(__file__).resolve().parents[1]


class Member(C.Structure):
    _fields_ = [('code', C.c_ubyte * 32), ('verifier', C.c_ubyte * 20),
                ('key', C.c_ubyte * 91), ('key_len', C.c_size_t), ('registered_at', C.c_uint64)]


class Protocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        out = Path(cls.temp.name) / 'protocol.so'
        subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-o', str(out), str(ROOT/'fw/protocol.c')], check=True)
        cls.lib = C.CDLL(str(out))
        cls.lib.rpc_http.argtypes = [C.c_char_p, C.c_size_t, C.POINTER(C.c_void_p), C.POINTER(C.c_size_t)]
        cls.lib.rpc_result.argtypes = [C.c_char_p, C.c_size_t, C.c_uint, C.c_char_p, C.c_size_t]
        cls.lib.rpc_quantity.argtypes = [C.c_char_p, C.POINTER(C.c_uint64)]
        cls.lib.rpc_decode_member.argtypes = [C.c_char_p, C.POINTER(Member)]
        cls.lib.rpc_keccak.argtypes = [C.c_char_p, C.c_size_t, C.c_void_p]

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def http(self, data):
        b = C.create_string_buffer(data)
        p, n = C.c_void_p(), C.c_size_t()
        rc = self.lib.rpc_http(b, len(data), C.byref(p), C.byref(n))
        return rc, C.string_at(p, n.value) if rc == 0 else None

    def result(self, s):
        b = C.create_string_buffer(4098)
        return self.lib.rpc_result(s, len(s), 7, b, len(b)), b.value

    def test_http_framing(self):
        for raw in [b'HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc',
                    b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\n\r\n']:
            self.assertEqual(self.http(raw), (0, b'abc'))
            for i in range(len(raw)):
                self.assertEqual(self.http(raw[:i])[0], -1)

    def test_http_smuggling_rejected(self):
        for head, body in [
            (b'Content-Length: 3\r\nContent-Length: 3', b'abc'),
            (b'Content-Length: 3\r\nTransfer-Encoding: chunked', b'abc'),
            (b'Content-Length: 2', b'abc'), (b'Content-Length: 4', b'abc'),
            (b'Content-Length: 99999999999999999', b'abc'),
            (b'Content-Encoding: gzip\r\nContent-Length: 3', b'abc'),
            (b'Transfer-Encoding: chunked', b'ffffffff\r\n'),
            (b'Transfer-Encoding: chunked', b'3\r\nabc\r\n0\r\n\r\nextra'),
            (b'Transfer-Encoding: chunked', b'3;extension\r\nabc\r\n0\r\n\r\n')]:
            self.assertEqual(self.http(b'HTTP/1.1 200 OK\r\n'+head+b'\r\n\r\n'+body)[0], -1)
        self.assertEqual(self.http(b'HTTP/1.1 403 Denied\r\nContent-Length: 0\r\n\r\n')[0], -1)

    def test_json_envelope(self):
        for obj in [{'jsonrpc':'2.0', 'id':7, 'result':'0x1'}, {'result':'0x1', 'jsonrpc':'2.0', 'id':7}]:
            self.assertEqual(self.result(json.dumps(obj).encode()), (0,b'0x1'))
        for raw in [b'{"jsonrpc":"2.0","id":7,"result":"0x1","result":"0x0"}',
                    b'{"jsonrpc":"2.0","id":7,"error":{"message":"0x1"}}',
                    b'{"jsonrpc":"2.0","id":8,"result":"0x1"}',
                    b'{"jsonrpc":"2.0","id":"7","result":"0x1"}',
                    b'{"jsonrpc":"2.0","id":07,"result":"0x1"}',
                    b'{"jsonrpc":"2.0","id":7,"result":"0x1"}junk',
                    b'{"jsonrpc":"2.0","id":7,"result":"0x\\u0031"}',
                    b'{"jsonrpc":"2.0","id":7,"result":"0x1",}',
                    b'{"jsonrpc":"2.0","id":7,"result":"0xz"}']:
            self.assertEqual(self.result(raw)[0],-1,raw)

    def test_quantities_and_boolean(self):
        n=C.c_uint64()
        for v in [0,1,84532,2**64-1]:
            self.assertEqual(self.lib.rpc_quantity(hex(v).encode(),C.byref(n)),0)
            self.assertEqual(n.value,v)
        for v in ['0x','0x00','0x10000000000000000','-1','0xz']:
            self.assertEqual(self.lib.rpc_quantity(v.encode(),C.byref(n)),-1)
        for v in [0,1]: self.assertEqual(self.lib.rpc_bool(('0x'+f'{v:064x}').encode()),v)
        for v in ['0x1','0x'+f'{2:064x}','0x'+f'{256:064x}']:
            self.assertEqual(self.lib.rpc_bool(v.encode()),-1)

    def test_abi(self):
        code,verifier,key=bytes(range(32)),bytes(range(20)),b'\x04'+bytes(range(64))
        raw=encode(['bytes32','address','bytes','bytes','uint256'],[code,verifier,key,b'data',123])
        def decode(b):
            m=Member();rc=self.lib.rpc_decode_member(('0x'+b.hex()).encode(),C.byref(m));return rc,m
        rc,m=decode(raw);self.assertEqual(rc,0)
        self.assertEqual(bytes(m.code),code);self.assertEqual(bytes(m.verifier),verifier)
        self.assertEqual(bytes(m.key)[:m.key_len],key);self.assertEqual(m.registered_at,123)
        for i in range(len(raw)): self.assertEqual(decode(raw[:i])[0],-1)
        for at in [32,64,96,128,192+65]:
            bad=bytearray(raw);bad[at]^=1;self.assertEqual(decode(bad)[0],-1)
        absent=encode(['bytes32','address','bytes','bytes','uint256'],[code,verifier,key,b'',0])
        self.assertEqual(decode(absent)[0],-1)

    def test_keccak(self):
        for n in [0,1,32,65,91,135,136,137,271,272,1024]:
            data=os.urandom(n);want=keccak.new(digest_bits=256,data=data).digest();out=C.create_string_buffer(32)
            self.lib.rpc_keccak(data,n,out);self.assertEqual(out.raw,want)


if __name__=='__main__': unittest.main()
