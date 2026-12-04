"""`--node http://user:pass@host:port`: the credentials in the URL reach bitcoind.

No bitcoind here: a JSON-RPC stub on localhost that, like bitcoind, answers 401 without the right
HTTP Basic credentials.
"""
import base64
import http.server
import json
import threading
import unittest

from pqb.errors import NodeError
from pqb.node import Node


class _Stub(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.seen.append((self.path, self.headers.get('Authorization')))
        call = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.headers.get('Authorization') != self.server.expect:
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps({'result': [call['method'], self.path], 'error': None,
                           'id': call['id']}).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestHttpNode(unittest.TestCase):
    def stub(self, user, password):
        srv = http.server.HTTPServer(('127.0.0.1', 0), _Stub)
        srv.expect = 'Basic ' + base64.b64encode(('%s:%s' % (user, password)).encode()).decode()
        srv.seen = []
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def test_url_credentials_are_sent_as_basic_auth(self):
        srv = self.stub('u', 'p')
        node = Node('http://u:p@127.0.0.1:%d' % srv.server_port)
        self.assertEqual(node.call('getblockcount'), ['getblockcount', '/'])

    def test_wallet_path_and_percent_encoded_password(self):
        srv = self.stub('u', 'p@ss:w/rd')
        node = Node('http://u:p%%40ss%%3Aw%%2Frd@127.0.0.1:%d/' % srv.server_port)
        self.assertEqual(node.call('getbalance', wallet='pqw'), ['getbalance', '/wallet/pqw'])
        self.assertEqual(srv.seen[-1][0], '/wallet/pqw')

    def test_wrong_password_is_a_node_error(self):
        srv = self.stub('u', 'p')
        node = Node('http://u:wrong@127.0.0.1:%d' % srv.server_port)
        with self.assertRaises(NodeError):
            node.call('getblockcount')

    def test_no_credentials_sends_no_header(self):
        srv = self.stub('u', 'p')
        node = Node('http://127.0.0.1:%d' % srv.server_port)
        with self.assertRaises(NodeError):
            node.call('getblockcount')
        self.assertIsNone(srv.seen[-1][1])


if __name__ == '__main__':
    unittest.main()
