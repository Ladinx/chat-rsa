import http.server
import requests
import sys
import time
from rsa_core import decrypt


def make_handler(priv_key, pub_key, local_name):
    """Cria uma classe handler HTTP com as chaves e nome fixados (closure)."""
    class MessageHandler(http.server.BaseHTTPRequestHandler):
        priv = priv_key
        pub = pub_key
        my_name = local_name
        peer_name = "par"

        def do_GET(self):
            if self.path == '/pubkey':
                n, e = self.pub
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(f"{n},{e},{self.my_name}".encode())

        def do_POST(self):
            if self.path == '/message':
                length = int(self.headers.get('Content-Length', 0))
                ct = self.rfile.read(length)
                try:
                    msg = decrypt(self.priv, ct).decode()
                    sys.stdout.write("\r\033[K")
                    sys.stdout.write(
                        f"\033[94m[{self.peer_name}]\033[0m {msg}\n"
                    )
                    sys.stdout.write(f"\033[92m[{self.my_name}]\033[0m ")
                    sys.stdout.flush()
                    self.send_response(200)
                    self.end_headers()
                except Exception as e:
                    sys.stdout.write("\r\033[K")
                    sys.stdout.write(
                        f"\033[91m[!]\033[0m Erro ao decifrar: {e}\n"
                    )
                    sys.stdout.flush()
                    self.send_response(400)
                    self.end_headers()

        def log_message(self, format, *args):
            pass

    return MessageHandler


def fetch_peer_info(host, port, retries=30, delay=1):
    """Obtém chave pública e nome do par com retry automático.
    Retorna ((n, e), nome_do_par)."""
    url = f"http://{host}:{port}/pubkey"
    for attempt in range(retries):
        try:
            resp = requests.get(url, timeout=5)
            parts = resp.text.split(',')
            n, e, name = int(parts[0]), int(parts[1]), parts[2]
            return (n, e), name
        except Exception as e:
            if attempt < retries - 1:
                print(f"[*] Aguardando par ficar disponível... ({e})")
                time.sleep(delay)
            else:
                raise


def send_encrypted(peer_host, peer_port, ct: bytes):
    url = f"http://{peer_host}:{peer_port}/message"
    requests.post(url, data=ct)
