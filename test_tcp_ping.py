import sys, unittest, time, threading, queue, socket, errno
from unittest.mock import patch
import monitor_ping as m

class TcpTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(m.parse_tcp_endpoint('177.70.108.100:443'),('177.70.108.100',443))
        self.assertEqual(m.parse_tcp_endpoint('127.0.0.1:65535'),('127.0.0.1',65535))
        for x in ('127.0.0.1','bad:443','127.0.0.1:0','127.0.0.1:65536','127.0.0.1:-1','127.0.0.1:4.5','[::1]:443','127.0.0.1:abc'):
            with self.assertRaises(ValueError):m.parse_tcp_endpoint(x)
    def test_connect_real(self):
        with socket.socket() as srv:
            srv.bind(('127.0.0.1',0));srv.listen(4)
            port=srv.getsockname()[1]
            r=m.tcp_probe('127.0.0.1',port,500,threading.Event())
            self.assertEqual(r.kind,'ABERTA');self.assertGreaterEqual(r.rtt,0)
            conn,_=srv.accept();conn.settimeout(.5);self.assertEqual(conn.recv(1),b'');conn.close()
        r=m.tcp_probe('127.0.0.1',port,500,threading.Event())
        self.assertEqual(r.kind,'RECUSADA');self.assertIsNone(r.rtt)
    def test_timeout_cancel(self):
        class FakeSocket:
            closed=False
            def __enter__(self):return self
            def __exit__(self,*args):self.closed=True
            def setblocking(self,*args):pass
            def connect_ex(self,*args):return 10035
        def fake_select(r,w,e,t):time.sleep(t);return [],[],[]
        for cancel in (False,True):
            sock=FakeSocket(); stop=threading.Event()
            if cancel: threading.Timer(.03,stop.set).start()
            start=time.monotonic()
            with patch.object(m.socket,'socket',return_value=sock),patch.object(m.select,'select',side_effect=fake_select):
                reply=m.tcp_probe('127.0.0.1',443,3000 if cancel else 100,stop)
            self.assertTrue(sock.closed);self.assertLess(time.monotonic()-start,.3)
            if cancel:self.assertIsNone(reply)
            else:self.assertEqual(reply.kind,'TIMEOUT')
    def test_stats(self):
        s=m.TcpStats('127.0.0.1:443',3)
        def probe(kind):return s.apply(m.TcpReply(kind,1.5 if kind=='ABERTA' else None,m.wall_now(),time.monotonic(),kind))
        self.assertIsNone(probe('RECUSADA'));self.assertEqual(s.host.outages,0)
        self.assertEqual(probe('ABERTA').kind,'DETECTADO');self.assertEqual(s.state()[0],'ABERTA')
        self.assertIsNone(probe('TIMEOUT'));self.assertEqual(s.state()[0],'VALIDANDO 1/3')
        self.assertIsNone(probe('ERRO LOCAL'));self.assertEqual(s.host.monitor_errors,1)
        self.assertIsNone(probe('TIMEOUT'));self.assertIsNone(probe('RECUSADA'))
        self.assertEqual(probe('INACESSÍVEL').kind,'QUEDA');self.assertEqual(s.state()[0],'INDISPONÍVEL')
        self.assertEqual(probe('ABERTA').kind,'RECUPERADO');self.assertEqual(s.host.sent,7);self.assertEqual(s.host.received,2)
    def test_parallel(self):
        servers=[socket.socket() for _ in range(2)]
        for srv in servers:srv.bind(('127.0.0.1',0));srv.listen(8)
        endpoints=[srv.getsockname()[1] for srv in servers]
        stops=[threading.Event(),threading.Event()];qs=[queue.Queue(),queue.Queue()];threads=[]
        try:
            for port,stop,q in zip(endpoints,stops,qs):
                t=threading.Thread(target=m.tcp_worker,args=('127.0.0.1',port,.5,500,True,stop,q));t.start();threads.append(t)
            for q in qs:self.assertEqual(q.get(timeout=2)[1].kind,'ABERTA')
            q=queue.Queue();m.tcp_worker('127.0.0.1',endpoints[0],.5,500,False,threading.Event(),q)
            self.assertEqual(q.get()[0],'error');self.assertEqual(q.get()[0],'finished')
            for q in qs:self.assertEqual(q.get(timeout=2)[1].kind,'ABERTA')
        finally:
            for stop in stops:stop.set()
            for t in threads:t.join(1);self.assertFalse(t.is_alive())
            for srv in servers:srv.close()
        self.assertFalse(m.TCP_ACTIVE)
    def test_local_error(self):
        with patch.object(m.socket,'socket',side_effect=OSError(errno.EMFILE,'too many sockets')):
            r=m.tcp_probe('127.0.0.1',443,500,threading.Event());self.assertEqual(r.kind,'ERRO LOCAL')
if __name__ == '__main__':unittest.main(verbosity=2)
