"""SMTP stand-in for the sending service. Answers 451 while CTL file says refuse."""
import os, socket, ssl, sys, threading, time
port, cert, key, outdir, ctl = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
os.makedirs(outdir, exist_ok=True)
n = [len(os.listdir(outdir))]; lock = threading.Lock()
def refusing():
    try: return open(ctl).read().strip() == "refuse"
    except OSError: return False
def talk(c):
    f = c.makefile("rwb")
    def say(s): f.write(s.encode() + b"\r\n"); f.flush()
    say("220 sink ESMTP"); frm = rcpt = ""
    while line := f.readline():
        v = line.strip(); u = v.upper()
        if u.startswith(b"EHLO"): say("250-sink\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 STARTTLS")
        elif u == b"STARTTLS":
            say("220 go")
            tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls.minimum_version = ssl.TLSVersion.TLSv1_2
            tls.load_cert_chain(cert, key)
            c = tls.wrap_socket(c, server_side=True); f = c.makefile("rwb")
        elif u.startswith(b"AUTH"): say("235 ok")
        elif u.startswith(b"MAIL FROM"): frm = v[10:].decode(errors="replace"); say("250 ok")
        elif u.startswith(b"RCPT TO"):
            if refusing(): say("451 4.3.0 try again later")
            else: rcpt = v[8:].decode(errors="replace"); say("250 ok")
        elif u == b"DATA":
            say("354 go"); m = []
            while (x := f.readline()) != b".\r\n":
                if not x: return
                m.append(x[1:] if x.startswith(b"..") else x)
            with lock:
                n[0] += 1
                open(f"{outdir}/{n[0]:04d}.eml", "wb").write(f"X-Lab: from={frm} rcpt={rcpt}\r\n".encode() + b"".join(m))
            say("250 taken")
        elif u == b"RSET": say("250 ok")
        elif u == b"QUIT": say("221 bye"); return
        else: say("250 ok")
ls = socket.create_server(("127.0.0.1", port), backlog=100)
while True:
    c, _ = ls.accept()
    threading.Thread(target=lambda c=c: (lambda: talk(c))() if True else None, daemon=True).start()
