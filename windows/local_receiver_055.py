"""TAMDA DEV-05.5 experimental LAN receiver. Synthetic input only."""
import asyncio, base64, hashlib, hmac, ipaddress, json, secrets, sys, threading, time, tkinter as tk
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
BASE=Path(__file__).resolve().parent
ROOT=BASE.parents[1]
APP=ROOT/"integration_v01"
for path in (ROOT/"src",APP,APP/"_qr_lib",BASE.parent/"_lib"):
    sys.path.insert(0,str(path))
import qrcode
from aiortc import RTCPeerConnection, RTCConfiguration, RTCSessionDescription
from direct_input import deliver
HOST=sys.argv[1]
NETWORK=ipaddress.ip_network(HOST+"/"+sys.argv[2],strict=False)
ORIGIN="http://"+HOST+":18765"
WEB="https://nvt2304-web.github.io/tamda-barcode/v055/"
WEB_ORIGIN="https://nvt2304-web.github.io"
SID=secrets.token_hex(16)
KEY=secrets.token_bytes(32)
LOCK=threading.Lock()
LOOP=asyncio.new_event_loop()
STATE=dict(armed=False,connected=False,count=0,auto_enter=True,status="Waiting for phone",stop=False)
pc=None
generation=0
offer=None
answered=False
created=0
seen=0
last_scan=0
def b64(x): return base64.urlsafe_b64encode(x).decode("ascii").rstrip("=")
def un64(x): return base64.urlsafe_b64decode(x+"="*(-len(x)%4))
def mac(kind,g,s): return b64(hmac.new(KEY,f"{kind}:{SID}:{g}:{s}".encode("ascii"),hashlib.sha256).digest())
def valid(s):
    return isinstance(s,str) and s.startswith("TAMDA-TEST-") and 1<=len(s[11:])<=80 and all(c.isalnum() or c in " ._|-" for c in s[11:])
def host_only(sdp):
    a=[x for x in sdp.splitlines() if x.startswith("a=candidate:")]
    return bool(a) and all(" typ host " in x+" " for x in a)
def direct(p):
    # aiortc/aioice internal selected pair; fail closed if layout changes.
    try:
        pairs=p.sctp.transport.transport._connection._nominated
        return bool(pairs) and all(v.local_candidate.type=="host" and v.remote_candidate.type=="host" and v.local_candidate.host==HOST and ipaddress.ip_address(v.remote_candidate.host) in NETWORK for v in pairs.values())
    except Exception:
        return False
def pause(message):
    with LOCK:
        STATE.update(armed=False,connected=False,status=message)
async def new_session():
    global pc,generation,offer,answered,created,seen,last_scan
    pause("Waiting for new LAN session")
    with LOCK: offer=None
    old=pc
    pc=None
    if old: await old.close()
    generation+=1
    g=generation
    p=RTCPeerConnection(RTCConfiguration(iceServers=[]))
    pc=p
    answered=False
    seen=0
    last_scan=0
    c=p.createDataChannel("tamda-test",ordered=True)
    @c.on("close")
    def close_channel():
        if pc is p: pause("Disconnected - waiting for new session")
    @c.on("message")
    def receive(message):
        global seen,last_scan
        if pc is not p or not answered: return
        now=time.monotonic()
        if not direct(p):
            pause("LAN selected pair not verified")
            if c.readyState=="open": c.send("REJECT")
            return
        if isinstance(message,str) and message.startswith("PING:"):
            n=message[5:]
            if len(n)!=24 or any(x not in "0123456789abcdef" for x in n): return
            with LOCK:
                if STATE["stop"]: return
                if not seen or now-seen>=18: STATE["armed"]=False
                seen=now
                STATE["connected"]=True
                STATE["status"]="Ready" if STATE["armed"] else "P2P CONNECTED - press START RECEIVING"
                c.send("PONG:"+n+":"+("1" if STATE["armed"] else "0"))
            return
        with LOCK:
            if STATE["stop"]: return
            if not valid(message) or not STATE["armed"] or not seen or now-seen>=18 or now-last_scan<1.5:
                STATE["armed"]=False
                STATE["status"]="Input rejected - paused"
                c.send("REJECT")
                return
            last_scan=now
            try:
                deliver(message,auto_enter=STATE["auto_enter"])
                STATE["count"]+=1
                c.send("ACK-TEST")
            except Exception:
                STATE.update(armed=False,status="Input uncertain - check target")
                if c.readyState=="open": c.send("REJECT")
    await asyncio.wait_for(p.setLocalDescription(await p.createOffer()),20)
    # Advertise only physical LAN IPv4 candidates.
    lines=p.localDescription.sdp.splitlines()
    sdp="\r\n".join(x for x in lines if not x.startswith("a=candidate:") or (len(x.split())>=8 and x.split()[4]==HOST and x.split()[7]=="host"))+"\r\n"
    if not host_only(sdp): raise RuntimeError("No physical LAN candidate")
    s=b64(sdp.encode())
    with LOCK: offer=dict(g=g,s=s,m=mac("offer",g,s))
    created=time.monotonic()
async def apply_answer(o):
    global answered
    g=o.get("g")
    s=o.get("s")
    m=o.get("m")
    if type(g) is not int or g!=generation or not isinstance(s,str) or len(s)>12000 or not isinstance(m,str) or not hmac.compare_digest(mac("answer",g,s),m): return False
    if answered: return True
    p=pc
    sdp=un64(s).decode("utf-8")
    if not p or not host_only(sdp): return False
    await p.setRemoteDescription(RTCSessionDescription(sdp=sdp,type="answer"))
    if pc is not p: return False
    answered=True
    return True
async def supervise():
    global created
    try:
        while True:
            with LOCK:
                if STATE["stop"]: break
            now=time.monotonic()
            if seen and now-seen>=18: pause("Heartbeat lost - paused")
            if pc is None or pc.connectionState in ("failed","closed") or (seen and now-seen>=25) or (not seen and now-created>=60):
                try: await new_session()
                except Exception:
                    pause("Session creation failed - retrying")
                    created=time.monotonic()
                    await asyncio.sleep(5)
            await asyncio.sleep(1)
    finally:
        if pc: await pc.close()
BRIDGE_HTML=b"""<!doctype html><html><head><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>TAMDA LAN</title></head><body><h2>TAMDA LAN</h2><p id="status">Keep this tab open. Return to scanner.</p><script src="/bridge.js"></script></body></html>"""
BRIDGE_JS=b"""const sid=location.hash.slice(1);history.replaceState(null,"","/");const origin="https://nvt2304-web.github.io",op=window.opener,st=document.getElementById("status");let busy=false;async function tick(){if(busy||!op||op.closed||! /^[a-f0-9]{32}$/.test(sid))return;busy=true;try{const r=await fetch("/offer?sid="+sid,{cache:"no-store",signal:AbortSignal.timeout(5000)});if(r.ok){op.postMessage({kind:"offer",sid,value:await r.json()},origin);st.textContent="LAN available. Keep this tab open.";}else st.textContent="Waiting for LAN session";}catch{st.textContent="LAN interrupted - retrying";}finally{busy=false;}}window.addEventListener("message",async e=>{if(e.origin!==origin||e.source!==op||e.data?.kind!=="answer"||e.data.sid!==sid)return;try{await fetch("/answer?sid="+sid,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(e.data.value),signal:AbortSignal.timeout(8000)});}catch{}});setInterval(tick,2000);window.addEventListener("online",tick);document.addEventListener("visibilitychange",tick);tick();"""
class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(8)
    def log_message(self,*args): pass
    def allowed(self):
        return ipaddress.ip_address(self.client_address[0]) in NETWORK and self.headers.get("Host")==HOST+":18765"
    def reply(self,code,body=b"",mime="text/plain"):
        self.send_response(code)
        for k,v in {"Content-Type":mime,"Content-Length":str(len(body)),"Cache-Control":"no-store","Referrer-Policy":"no-referrer","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"}.items(): self.send_header(k,v)
        if self.headers.get("Origin")==WEB_ORIGIN:
            self.send_header("Access-Control-Allow-Origin",WEB_ORIGIN)
            self.send_header("Vary","Origin")
        self.end_headers()
        self.wfile.write(body)
    def do_OPTIONS(self):
        if not self.allowed() or self.headers.get("Origin")!=WEB_ORIGIN or self.path not in ("/offer?sid="+SID,"/answer?sid="+SID):
            return self.reply(403)
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin",WEB_ORIGIN)
        self.send_header("Access-Control-Allow-Methods","GET, POST")
        self.send_header("Access-Control-Allow-Headers","Content-Type")
        self.send_header("Access-Control-Allow-Private-Network","true")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length","0")
        self.end_headers()
    def do_GET(self):
        if not self.allowed(): return self.reply(403)
        if self.path=="/offer?sid="+SID and self.headers.get("Origin")==WEB_ORIGIN:
            with LOCK: data=offer
            if data: return self.reply(200,json.dumps(data).encode(),"application/json")
            return self.reply(503)
        self.reply(404)
    def do_POST(self):
        if not self.allowed() or self.path!="/answer?sid="+SID or self.headers.get("Origin")!=WEB_ORIGIN or self.headers.get("Content-Type")!="application/json": return self.reply(403)
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=16000: return self.reply(400)
            obj=json.loads(self.rfile.read(n))
            if not isinstance(obj,dict): return self.reply(400)
            ok=asyncio.run_coroutine_threadsafe(apply_answer(obj),LOOP).result(timeout=20)
        except Exception: ok=False
        self.reply(200 if ok else 400)
class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=False
    def handle_error(self,*args): pass
def worker():
    asyncio.set_event_loop(LOOP)
    LOOP.run_forever()
if __name__=="__main__":
    t=threading.Thread(target=worker,daemon=True)
    t.start()
    server=None
    future=None
    try:
        server=Server((HOST,18765),Handler)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        future=asyncio.run_coroutine_threadsafe(supervise(),LOOP)
        root=tk.Tk()
        root.title("TAMDA BARCODE - DEV-05.5")
        root.geometry("460x560")
        tk.Label(root,text="TAMDA BARCODE",font=("Segoe UI",18,"bold")).pack(pady=10)
        status=tk.StringVar()
        count=tk.StringVar()
        tk.Label(root,textvariable=status,wraplength=420).pack(pady=6)
        url=WEB+"#"+b64(json.dumps(dict(v=2,sid=SID,key=KEY.hex(),ip=HOST),separators=(",",":")).encode())
        qr=qrcode.QRCode(box_size=4,border=4,error_correction=qrcode.constants.ERROR_CORRECT_L)
        qr.add_data(url);qr.make(fit=True)
        matrix=qr.get_matrix();n=len(matrix)*4
        image=tk.PhotoImage(width=n,height=n)
        for y,row in enumerate(matrix):
            image.put("{"+" ".join("black" if cell else "white" for cell in row for _ in range(4))+"}",to=(0,y*4))
            for k in range(1,4): image.put("{"+" ".join("black" if cell else "white" for cell in row for _ in range(4))+"}",to=(0,y*4+k))
        label=tk.Label(root,image=image)
        label.pack()
        enter=tk.BooleanVar(value=True)
        def setting():
            with LOCK: STATE["auto_enter"]=bool(enter.get())
        tk.Checkbutton(root,text="Automatic Enter",variable=enter,command=setting).pack()
        def arm():
            with LOCK:
                if not STATE["connected"] or not seen or time.monotonic()-seen>=18: return
                STATE.update(armed=True,status="Ready")
            root.iconify()
        def manual_pause():
            with LOCK: STATE.update(armed=False,status="Paused")
        tk.Button(root,text="START RECEIVING",command=arm).pack(pady=4)
        tk.Button(root,text="PAUSE",command=manual_pause).pack(pady=4)
        tk.Label(root,textvariable=count).pack()
        def close():
            with LOCK: STATE.update(stop=True,armed=False)
            root.destroy()
        tk.Button(root,text="EXIT",command=close).pack(pady=4)
        root.protocol("WM_DELETE_WINDOW",close)
        def poll():
            with LOCK:
                status.set(STATE["status"]);count.set("Input attempts sent: "+str(STATE["count"]))
                connected=STATE["connected"]
            if connected and label.winfo_manager(): label.pack_forget()
            root.after(250,poll)
        root.after(250,poll)
        root.mainloop()
    finally:
        with LOCK: STATE.update(stop=True,armed=False)
        if server: server.shutdown();server.server_close()
        if future:
            try: future.result(timeout=25)
            except Exception: future.cancel()
        LOOP.call_soon_threadsafe(LOOP.stop)
        t.join(timeout=5)
