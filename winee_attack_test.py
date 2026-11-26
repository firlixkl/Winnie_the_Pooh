#!/usr/bin/env python3
"""Pruebas controladas para Winee de Pou (solo honeypots propios/autorizados).

Por defecto SOLO permite destino loopback. Para una IP privada de tu laboratorio,
usa --i-understand-authorized. No hace explotación real, DoS, descargas ni cambios
persistentes. Genera un informe JSON con cada prueba y su resultado de transporte.
"""
from __future__ import annotations
import argparse, base64, ipaddress, json, socket, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path

PORTS = {"ssh":2222, "telnet":2223, "ftp":2121, "mysql":3307, "redis":6380, "web":8080}

class Runner:
    def __init__(self, host: str, timeout: float, delay: float):
        self.host, self.timeout, self.delay = host, timeout, delay
        self.results: list[dict] = []
    def record(self, service, name, ok, detail=""):
        item={"service":service,"test":name,"ok":bool(ok),"detail":str(detail)[:500]}
        self.results.append(item)
        print(f"{'[OK]' if ok else '[!!]'} {service:7} | {name}: {detail}")
        time.sleep(self.delay)
    def tcp(self, service, port, name, payload=None, read=512):
        try:
            with socket.create_connection((self.host,port), self.timeout) as s:
                s.settimeout(self.timeout)
                banner=b""
                try: banner=s.recv(read)
                except socket.timeout: pass
                if payload:
                    s.sendall(payload)
                    try: banner += s.recv(read)
                    except (socket.timeout, ConnectionResetError): pass
            self.record(service,name,True,f"TCP conectado; respuesta={banner[:120]!r}")
            return banner
        except Exception as e:
            self.record(service,name,False,f"{type(e).__name__}: {e}")
            return b""
    def http(self, method, path, data=None, headers=None, name=None):
        url=f"http://{self.host}:{PORTS['web']}{path}"
        req=urllib.request.Request(url,data=data,headers=headers or {},method=method)
        try:
            with urllib.request.urlopen(req,timeout=self.timeout) as r:
                body=r.read(512)
                self.record("web",name or f"{method} {path}",True,f"HTTP {r.status}; bytes={len(body)}")
                return r.status,body
        except urllib.error.HTTPError as e:
            body=e.read(256)
            self.record("web",name or f"{method} {path}",True,f"HTTP {e.code} (respuesta válida del señuelo)")
            return e.code,body
        except Exception as e:
            self.record("web",name or f"{method} {path}",False,f"{type(e).__name__}: {e}")
            return None,b""
    def web_tests(self):
        self.http("GET","/",name="portada")
        for path in ("/index.php","/robots.txt","/.env","/.git/config","/.git/HEAD","/backup.zip","/server-status","/wp-login.php","/phpmyadmin/"):
            self.http("GET",path,name=f"descubrimiento {path}")
        for path in ("/login","/admin","/wp-login.php","/phpmyadmin/"):
            body=urllib.parse.urlencode({"username":"qa_user","password":"WrongPass-2026!"}).encode()
            self.http("POST",path,body,{"Content-Type":"application/x-www-form-urlencoded"},f"login fallido {path}")
        # Cadenas de prueba inertes: solo llegan al simulador de la aplicación.
        probes=[
            ("/search?q="+urllib.parse.quote("' OR 1=1-- "),"SQLi boolean-based"),
            ("/search?q="+urllib.parse.quote("' UNION SELECT 1,2,3-- "),"SQLi UNION"),
            ("/search?q="+urllib.parse.quote("' AND SLEEP(1)-- "),"SQLi time-based (payload textual)"),
            ("/view?file="+urllib.parse.quote("../../etc/passwd"),"LFI traversal"),
            ("/view?file="+urllib.parse.quote("php://filter/convert.base64-encode/resource=config.php"),"LFI php-filter"),
            ("/view?file="+urllib.parse.quote("http://127.0.0.1/example"),"RFI bloqueada"),
            ("/ping?host="+urllib.parse.quote("127.0.0.1; id"),"Command injection separador ;"),
            ("/ping?host="+urllib.parse.quote("127.0.0.1 && whoami"),"Command injection &&"),
            ("/ping?host="+urllib.parse.quote("127.0.0.1 | uname -a"),"Command injection pipe"),
            ("/comment?name=qa&comment="+urllib.parse.quote("<script>alert(1)</script>"),"XSS reflejado"),
        ]
        for path,label in probes: self.http("GET",path,name=label)
        # Prueba POST de XSS sin ejecutar nada en cliente.
        data=urllib.parse.urlencode({"name":"qa","comment":"<img src=x onerror=alert(1)>"}).encode()
        self.http("POST","/comment",data,{"Content-Type":"application/x-www-form-urlencoded"},"XSS reflejado por POST")
        # Subida de un fichero de texto inocuo, pequeño y sin ejecutar.
        boundary="----WineeTestBoundary7MA4YWxkTrZu0gW"
        payload=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"winee-test.txt\"\r\nContent-Type: text/plain\r\n\r\nWinee de Pou controlled test file\r\n--{boundary}--\r\n").encode()
        self.http("POST","/upload",payload,{"Content-Type":f"multipart/form-data; boundary={boundary}"},"subida fichero benigno")
    def ftp_tests(self):
        try:
            with socket.create_connection((self.host,PORTS['ftp']),self.timeout) as s:
                s.settimeout(self.timeout); banner=s.recv(512)
                s.sendall(b"USER qa_probe\r\n"); a=s.recv(512)
                s.sendall(b"PASS Incorrecta-2026!\r\n"); b=s.recv(512)
                s.sendall(b"QUIT\r\n")
            self.record("ftp","banner + USER/PASS fallido",True,f"{banner[:80]!r} {a[:80]!r} {b[:80]!r}")
        except Exception as e: self.record("ftp","banner + USER/PASS fallido",False,e)
    def redis_tests(self):
        cmds=[b"*1\r\n$4\r\nPING\r\n",b"*1\r\n$4\r\nINFO\r\n",b"*2\r\n$4\r\nAUTH\r\n$11\r\nwrong-pass!\r\n",b"*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$9\r\nmaxmemory\r\n"]
        for i,p in enumerate(cmds,1): self.tcp("redis",PORTS['redis'],f"comando de reconocimiento inocuo #{i}",p)
    def mysql_test(self):
        # Conexión + lectura de handshake; no envía credenciales ni modifica datos.
        self.tcp("mysql",PORTS['mysql'],"conexión y lectura handshake (sin login)")
    def telnet_test(self):
        try:
            with socket.create_connection((self.host,PORTS['telnet']),self.timeout) as s:
                s.settimeout(self.timeout); banner=s.recv(512)
                s.sendall(b"\xff\xfb\x01\r\n")
                try: prompt=s.recv(512)
                except socket.timeout: prompt=b""
                s.sendall(b"qa_probe\r\nIncorrecta-2026!\r\n")
            self.record("telnet","negociación + credenciales ficticias",True,f"banner={banner[:80]!r}; respuesta={prompt[:80]!r}")
        except Exception as e: self.record("telnet","negociación + credenciales ficticias",False,e)
    def ssh_test(self):
        banner=self.tcp("ssh",PORTS['ssh'],"banner SSH + identificación cliente",b"SSH-2.0-WineeQA_1.0\r\n")
        # Autenticación opcional con cliente del sistema, si existe; tres intentos como máximo.
        import shutil, subprocess
        ssh=shutil.which("ssh"); sshpass=shutil.which("sshpass")
        if not ssh or not sshpass:
            self.record("ssh","login fallido (cliente ssh)",False,"Se comprobó el banner; para generar intentos de autenticación instala openssh-client y sshpass")
            return
        for user in ("qa_probe","backup_probe"):
            cmd=[sshpass,"-p","Incorrecta-2026!",ssh,"-p",str(PORTS['ssh']),"-o","ConnectTimeout=3","-o","StrictHostKeyChecking=no","-o","UserKnownHostsFile=/dev/null","-o","PreferredAuthentications=password","-o","PubkeyAuthentication=no","-o","NumberOfPasswordPrompts=1",f"{user}@{self.host}","exit"]
            try:
                p=subprocess.run(cmd,capture_output=True,text=True,timeout=7)
                self.record("ssh",f"autenticación fallida usuario {user}",p.returncode!=0,(p.stderr or p.stdout or "ssh terminó")[-250:])
            except Exception as e: self.record("ssh",f"autenticación fallida usuario {user}",False,e)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host",default="127.0.0.1",help="IP/nombre del honeypot (por defecto loopback)")
    ap.add_argument("--timeout",type=float,default=3.0)
    ap.add_argument("--delay",type=float,default=0.25,help="pausa entre pruebas")
    ap.add_argument("--i-understand-authorized",action="store_true",help="permite destino privado no-loopback bajo tu responsabilidad")
    ap.add_argument("--skip-ssh-auth",action="store_true",help="solo banner SSH; omite los dos intentos de login")
    ap.add_argument("--out",default="winee-test-report.json")
    args=ap.parse_args()
    try:
        infos=socket.getaddrinfo(args.host,None,type=socket.SOCK_STREAM)
        ips=sorted({x[4][0] for x in infos})
        if not ips: raise ValueError("no se pudo resolver el destino")
        for raw in ips:
            ip=ipaddress.ip_address(raw.split("%",1)[0])
            if not ip.is_loopback and (not args.i_understand_authorized or not ip.is_private):
                raise ValueError(f"Destino {ip} no permitido. Usa loopback o una IP privada con --i-understand-authorized.")
    except Exception as e:
        print(f"ERROR destino: {e}",file=sys.stderr); return 2
    if args.timeout<=0 or args.delay<0: ap.error("timeout debe ser >0 y delay >=0")
    print(f"\nWinee de Pou · pruebas controladas contra {args.host} ({', '.join(ips)})")
    print("No se realizan cambios persistentes, explotación real ni DoS.\n")
    r=Runner(args.host,args.timeout,args.delay)
    r.ssh_test() if not args.skip_ssh_auth else r.tcp("ssh",PORTS['ssh'],"banner SSH",b"SSH-2.0-WineeQA_1.0\r\n")
    r.telnet_test(); r.ftp_tests(); r.mysql_test(); r.redis_tests(); r.web_tests()
    total=len(r.results); passed=sum(x['ok'] for x in r.results)
    report={"started_at":datetime.now(timezone.utc).isoformat(),"target":args.host,"resolved_ips":ips,"summary":{"total":total,"transport_ok":passed,"transport_failed":total-passed},"results":r.results}
    out=Path(args.out).expanduser().resolve(); out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(report,indent=2,ensure_ascii=False),encoding="utf-8")
    print(f"\nResumen transporte: {passed}/{total} pruebas conectaron/recibieron respuesta.")
    print(f"Informe: {out}")
    print("IMPORTANTE: [OK] confirma respuesta de red, NO que Vector haya clasificado correctamente el evento.")
    return 0 if passed else 1
if __name__=="__main__": raise SystemExit(main())
