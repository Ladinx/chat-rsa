import threading
import argparse
import select
import sys
import http.server

from rsa_core import gen_keys, encrypt
from transport import make_handler, fetch_peer_info, send_encrypted


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Chat RSA-OAEP via HTTP webhook entre dois terminais"
    )
    parser.add_argument('--my-port', type=int, default=9999,
                        help='Porta onde o servidor HTTP local escuta')
    parser.add_argument('--peer-port', type=int, default=10000,
                        help='Porta do par (para onde as mensagens sao enviadas)')
    args = parser.parse_args()

    my_name = input("Seu nome: ").strip()
    if not my_name:
        my_name = "eu"

    pub, priv = gen_keys()
    print("[*] Chaves RSA 1024-bit geradas.")

    HandlerClass = make_handler(priv, pub, my_name)
    server = http.server.HTTPServer(
        ('127.0.0.1', args.my_port), HandlerClass
    )
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    print(f"[*] Servidor HTTP ouvindo em 127.0.0.1:{args.my_port}")

    print(f"[*] Obtendo chave pública de 127.0.0.1:{args.peer_port}...")
    peer_pub, peer_name = fetch_peer_info('127.0.0.1', args.peer_port)
    HandlerClass.peer_name = peer_name
    print(f"[*] Conectado com \033[94m{peer_name}\033[0m")
    print("[*] Digite sua mensagem e pressione Enter. Ctrl+C para sair.")

    try:
        print(f"\033[92m[{my_name}]\033[0m ", end='', flush=True)
        while True:
            readable, _, _ = select.select([sys.stdin], [], [], 0.3)
            if readable:
                msg = sys.stdin.readline().strip()
                if msg:
                    ct = encrypt(peer_pub, msg.encode())
                    send_encrypted('127.0.0.1', args.peer_port, ct)
                print(f"\033[92m[{my_name}]\033[0m ", end='', flush=True)
    except KeyboardInterrupt:
        print("\n[*] Encerrando.")
        server.shutdown()
