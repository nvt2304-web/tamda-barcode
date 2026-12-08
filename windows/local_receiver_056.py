"""TAMDA DEV-05.6 experimental LAN receiver. Synthetic input only."""
import asyncio, base64, hashlib, hmac, ipaddress, json, secrets, sys, threading, time, tkinter as tk
from pathlib import Path
import ssl
from urllib.parse import urlencode
BASE=Path(__file__).resolve().parent
ROOT=BASE.parents[1]
APP=ROOT/"integration_v01"
for path in (ROOT/"src",APP,APP/"_qr_lib",BASE.parent/"_lib"):
    sys.path.insert(0,str(path))
import qrcode
import websockets
from aiortc import RTCPeerConnection, RTCConfiguration, RTCSessionDescription
from direct_input import deliver
HOST=sys.argv[1]
NETWORK=ipaddress.ip_network(HOST+"/"+sys.argv[2],strict=False)
ORIGIN="http://"+HOST+":18765"
WEB="https://nvt2304-web.github.io/tamda-barcode/v056/"
WEB_ORIGIN="https://nvt2304-web.github.io"
SID=secrets.token_hex(16)
TOKEN=secrets.token_hex(24)
PHONE=None
REQUESTS={}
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
    with LOCK: offer=dict(g=g,s=s)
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
def request_mac(src,r):
    return b64(hmac.new(KEY,f"request:{SID}:{src}:{r}".encode("ascii"),hashlib.sha256).digest())
def offer_mac(r,g,s):
    return b64(hmac.new(KEY,f"offer:{SID}:{r}:{g}:{s}".encode("ascii"),hashlib.sha256).digest())
async def signaling_message(ws,msg):
    global PHONE
    src=msg.get("src")
    if not isinstance(src,str) or not src.startswith("tamda-phone-") or len(src)!=44 or any(c not in "0123456789abcdef" for c in src[12:]): return
    payload=msg.get("payload")
    if not isinstance(payload,dict): return
    o=payload.get("tamda")
    if not isinstance(o,dict): return
    if msg.get("type")=="CANDIDATE":
        r=o.get("r"); m=o.get("m")
        if not isinstance(r,str) or len(r)!=32 or any(c not in "0123456789abcdef" for c in r) or not isinstance(m,str) or not hmac.compare_digest(request_mac(src,r),m): return
        if PHONE is not None and PHONE!=src: return
        if r in REQUESTS: return
        if len(REQUESTS)>=4096: return
        REQUESTS[r]=True
        PHONE=src
        with LOCK: current=offer
        if current:
            g=current["g"];s=current["s"]
            result=dict(g=g,s=s,r=r,m=offer_mac(r,g,s))
            await ws.send(json.dumps(dict(type="OFFER",dst=src,payload=dict(type="data",connectionId="tamda-"+SID,sdp=dict(type="offer",sdp=un64(s).decode()),tamda=result))))
    elif msg.get("type")=="ANSWER" and src==PHONE:
        try: await apply_answer(o)
        except Exception: pause("Answer rejected")
async def cloud():
    url="wss://0.peerjs.com/peerjs?"+urlencode(dict(key="peerjs",id="tamda-"+SID,token=TOKEN,version="1.5.5"))
    while not STATE["stop"]:
        try:
            async with websockets.connect(url,ssl=ssl.create_default_context(),open_timeout=10,close_timeout=2,max_size=65536) as ws:
                last=0
                while not STATE["stop"]:
                    if time.monotonic()-last>=5:
                        await ws.send('{"type":"HEARTBEAT"}')
                        last=time.monotonic()
                    try: raw=await asyncio.wait_for(ws.recv(),1)
                    except asyncio.TimeoutError: continue
                    if not isinstance(raw,str) or len(raw)>40000: continue
                    try: msg=json.loads(raw)
                    except ValueError: continue
                    if not isinstance(msg,dict): continue
                    if msg.get("type") in ("ERROR","ID-TAKEN","INVALID-KEY"): raise RuntimeError("Signaling unavailable")
                    await signaling_message(ws,msg)
        except Exception:
            if not STATE["connected"]: pause("Signaling unavailable - retrying")
            await asyncio.sleep(3)
async def supervise():
    task=asyncio.create_task(cloud())
    try:
        while not STATE["stop"]:
            now=time.monotonic()
            if seen and now-seen>=18: pause("Heartbeat lost - paused")
            if pc is None or pc.connectionState in ("failed","closed") or (seen and now-seen>=25) or (not seen and now-created>=60):
                try: await new_session()
                except Exception:
                    pause("Session creation failed - retrying")
                    await asyncio.sleep(5)
            await asyncio.sleep(1)
    finally:
        task.cancel()
        await asyncio.gather(task,return_exceptions=True)
        if pc: await pc.close()
def worker():
    asyncio.set_event_loop(LOOP)
    LOOP.run_forever()
if __name__=="__main__":
    t=threading.Thread(target=worker,daemon=True)
    t.start()
    server=None
    future=None
    try:
        future=asyncio.run_coroutine_threadsafe(supervise(),LOOP)
        root=tk.Tk()
        root.title("TAMDA BARCODE - DEV-05.6")
        root.geometry("460x560")
        tk.Label(root,text="TAMDA BARCODE",font=("Segoe UI",18,"bold")).pack(pady=10)
        status=tk.StringVar()
        count=tk.StringVar()
        tk.Label(root,textvariable=status,wraplength=420).pack(pady=6)
        url=WEB+"#"+b64(json.dumps(dict(v=3,sid=SID,key=KEY.hex()),separators=(",",":")).encode())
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
        if future:
            try: future.result(timeout=25)
            except Exception: future.cancel()
        LOOP.call_soon_threadsafe(LOOP.stop)
        t.join(timeout=5)
