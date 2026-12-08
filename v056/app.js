const el=id=>document.getElementById(id),status=s=>el("status").textContent=s;
const enc=new TextEncoder(),dec=new TextDecoder();
const b64=a=>btoa(String.fromCharCode(...a)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
const un64=s=>Uint8Array.from(atob(s.replaceAll("-","+").replaceAll("_","/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
const valid=s=>typeof s==="string"&&/^TAMDA-TEST-[\p{L}\p{N} ._|-]{1,80}$/u.test(s)&&!/[\r\n]/.test(s);
const hostOnly=s=>{const a=s.split(/\r?\n/).filter(x=>x.startsWith("a=candidate:"));return a.length&&a.every(x=>/ typ host(?: |$)/.test(x));};
let cfg,key,lanOrigin,bridge,pc,ch,gen=0,answer=null,epoch=0,closed=false,ready=false,pending=false,unknown=false,scanner=null,cameraEpoch=0,seq=0,count=0,lastCode=null,lastSend=0,lastPong=0,nonce="",nonceAt=0,timer,negotiating=false,probing=false;
function cameraStop(){cameraEpoch++;if(scanner){scanner.destroy();scanner=null;}}
function controls(on){ready=on;el("send").disabled=!on||pending;el("camera").disabled=!on;el("reset").disabled=!on;if(!on)cameraStop();}
function suspend(msg){if(pending){unknown=true;pending=false;clearTimeout(timer);}controls(false);status(msg+(unknown?" | Kiem tra ket qua nhap truoc khi thu lai.":""));}
function drop(){epoch++;suspend("Đang chờ phiên LAN mới");const old=pc;pc=null;ch=null;nonce="";if(old)old.close();}
async function mac(s){return b64(new Uint8Array(await crypto.subtle.sign("HMAC",key,enc.encode(s))));}
async function verified(s,sig){try{return await crypto.subtle.verify("HMAC",key,un64(sig),enc.encode(s));}catch{return false;}}
function gather(p){return new Promise((resolve,reject)=>{const check=()=>{if(p.iceGatheringState==="complete"){clearTimeout(t);p.removeEventListener("icegatheringstatechange",check);resolve();}};const t=setTimeout(()=>{p.removeEventListener("icegatheringstatechange",check);reject(Error("ICE timeout"));},15000);p.addEventListener("icegatheringstatechange",check);check();});}
async function direct(p){const pair=p.sctp?.transport?.iceTransport?.getSelectedCandidatePair?.();if(pair)return pair.local.type==="host"&&pair.remote.type==="host";const stats=await p.getStats();const t=[...stats.values()].find(x=>x.type==="transport"&&x.selectedCandidatePairId);const v=t&&stats.get(t.selectedCandidatePairId);return !!v&&stats.get(v.localCandidateId)?.candidateType==="host"&&stats.get(v.remoteCandidateId)?.candidateType==="host";}
let ws=null,started=false,requestBusy=false,requestNonce="",requestAt=0,phoneId="",token="",lastSignal=0;
const hex=n=>Array.from(crypto.getRandomValues(new Uint8Array(n)),x=>x.toString(16).padStart(2,"0")).join("");
function signal(type,payload){if(ws?.readyState===1)ws.send(JSON.stringify({type,dst:"tamda-"+cfg.sid,payload:{type:"data",connectionId:"tamda-"+cfg.sid,...payload}}));}
async function relay(){if(!answer||closed)return;signal("ANSWER",{sdp:{type:"answer",sdp:dec.decode(un64(answer.s))},tamda:answer});}
async function pollLan(){
 if(!started||closed||document.hidden)return;
 if(!ws||ws.readyState===3){const w=new WebSocket("wss://0.peerjs.com/peerjs?key=peerjs&id="+phoneId+"&token="+token+"&version=1.5.5");ws=w;w.onmessage=async e=>{if(ws!==w||closed||typeof e.data!=="string"||e.data.length>40000)return;try{const m=JSON.parse(e.data);if(m.type==="OPEN"){lastSignal=Date.now();pollLan();return;}if(m.src!=="tamda-"+cfg.sid||m.type!=="OFFER")return;const o=m.payload?.tamda;if(o?.r!==requestNonce||!requestNonce)return;if(!await verified("offer:"+cfg.sid+":"+o.r+":"+o.g+":"+o.s,o.m))return;await accept(o);}catch{}};w.onerror=()=>{if(!ready)status("Signaling chưa khả dụng – thử lại");};w.onclose=()=>{if(ws===w)ws=null;};return;}
 if(ws.readyState!==1||requestBusy)return;
 if(Date.now()-lastSignal>=5000){ws.send(JSON.stringify({type:"HEARTBEAT"}));lastSignal=Date.now();}
 if(lastPong&&Date.now()-lastPong<18000&&ch?.readyState==="open")return;
 if(requestNonce&&Date.now()-requestAt<5000)return;
 requestBusy=true;
 try{requestNonce=hex(16);requestAt=Date.now();signal("CANDIDATE",{candidate:{candidate:"",sdpMid:"0",sdpMLineIndex:0},tamda:{r:requestNonce,m:await mac("request:"+cfg.sid+":"+phoneId+":"+requestNonce)}});}finally{requestBusy=false;}
}
async function accept(o){
 if(closed||negotiating||!o||!Number.isSafeInteger(o.g)||o.g<1||o.g<gen||typeof o.s!=="string"||o.s.length>12000)return;
 negotiating=true;
 try{
  if(!await verified("offer:"+cfg.sid+":"+o.r+":"+o.g+":"+o.s,o.m)||closed)return;
  if(o.g===gen&&answer){if(!ch||ch.readyState!=="open")await relay();return;}
  drop();gen=o.g;answer=null;
  const s=dec.decode(un64(o.s));if(!hostOnly(s))throw Error("ICE rejected");
  const p=new RTCPeerConnection({iceServers:[]});pc=p;const e=epoch;
  const current=()=>!closed&&epoch===e&&pc===p;
  p.ondatachannel=ev=>{if(!current()||ch||ev.channel.label!=="tamda-test"){ev.channel.close();return;}const c=ev.channel;ch=c;c.onopen=()=>{if(current()){lastPong=Date.now();status("Đang xác minh phiên LAN");probe();}};c.onclose=()=>{if(current())suspend("Mất kết nối – chờ phiên mới");};c.onmessage=async ev=>{if(!current())return;const a=typeof ev.data==="string"?ev.data.split(":"):[];if(a.length===3&&a[0]==="PONG"&&a[1]===nonce&&Date.now()-nonceAt<6000&&["0","1"].includes(a[2])){nonce="";if(!await direct(p)||!current())return;lastPong=Date.now();controls(a[2]==="1"&&!unknown);if(!pending)status(unknown?"Đã kết nối lại. Kiểm tra kết quả rồi xác nhận bằng nút cho phép quét lại.":ready?"P2P CONNECTED – sẵn sàng":"P2P CONNECTED – nhấn START RECEIVING trên Windows");if(unknown)el("reset").disabled=false;}else if(ev.data==="ACK-TEST"&&pending){clearTimeout(timer);pending=false;count++;el("count").textContent="Đã xác nhận: "+count;el("send").disabled=!ready;}else if(ev.data==="REJECT"&&pending){clearTimeout(timer);pending=false;suspend("Windows từ chối – kiểm tra và bật nhận lại");}};};
  p.onconnectionstatechange=()=>{if(current()&&["failed","disconnected","closed"].includes(p.connectionState))suspend("Mất kết nối – chờ phục hồi");};
  await p.setRemoteDescription({type:"offer",sdp:s});await p.setLocalDescription(await p.createAnswer());await gather(p);
  if(!current())return;if(!hostOnly(p.localDescription.sdp))throw Error("ICE rejected");
  const a=b64(enc.encode(p.localDescription.sdp));answer={g:gen,s:a,m:await mac("answer:"+cfg.sid+":"+gen+":"+a)};await relay();
 }catch(e){if(!closed){drop();answer=null;status("Lỗi phiên LAN – chờ phiên mới: "+e.message);}}finally{negotiating=false;}
}
async function probe(){if(closed||probing||!pc||!ch)return;const p=pc,c=ch,e=epoch;if(lastPong&&Date.now()-lastPong>=18000)suspend("Mất heartbeat – chờ phiên mới");if(c.readyState!=="open"||!["connected","completed"].includes(p.iceConnectionState))return;if(nonce&&Date.now()-nonceAt<4000)return;probing=true;try{if(!await direct(p)||epoch!==e||closed)return;nonce=Array.from(crypto.getRandomValues(new Uint8Array(12)),x=>x.toString(16).padStart(2,"0")).join("");nonceAt=Date.now();c.send("PING:"+nonce);}catch{suspend("Mất kết nối");}finally{probing=false;}}
async function send(code){if(!ready||pending||unknown||!valid(code)||Date.now()-lastSend<2000)return;const p=pc,c=ch,e=epoch;pending=true;el("send").disabled=true;try{if(!await direct(p)||epoch!==e||!ready||!pending||c.readyState!=="open")throw Error("Không xác minh được đường truyền");lastSend=Date.now();c.send(code);timer=setTimeout(()=>suspend("Chưa xác định kết quả"),8000);}catch{suspend("Chưa xác định kết quả");}}
el("send").onclick=()=>send("TAMDA-TEST-"+String(++seq).padStart(3,"0"));
el("reset").onclick=()=>{if(unknown){unknown=false;probe();return;}lastCode=null;};
el("camera").onclick=async()=>{if(scanner||!ready)return;const e=++cameraEpoch;try{const {default:Q}=await import("../vendor/qr-scanner.min.js");if(e!==cameraEpoch||!ready||document.hidden)return;scanner=new Q(el("preview"),r=>{if(ready&&!pending&&valid(r.data)&&r.data!==lastCode&&Date.now()-lastSend>=2000){lastCode=r.data;send(r.data);}},{preferredCamera:"environment",returnDetailedScanResult:true,maxScansPerSecond:5});await scanner.start();if(e===cameraEpoch)el("cameraStatus").textContent="CAMERA READY";}catch{if(e===cameraEpoch){cameraStop();el("cameraStatus").textContent="Không mở được camera";}}};
el("bridge").onclick=()=>{if(!closed&&cfg){started=true;pollLan();}};
function stop(){closed=true;if(ws)ws.close();drop();el("bridge").disabled=true;status("Đã ngắt. Quét QR mới để kết nối.");}
el("stop").onclick=stop;window.addEventListener("pagehide",stop);document.addEventListener("visibilitychange",()=>{if(document.hidden)cameraStop();else {probe();pollLan();}});window.addEventListener("online",()=>{probe();pollLan();});
(async()=>{const raw=location.hash.slice(1);if(!raw||raw.length>1000)throw Error("Quét QR ghép nối trên Windows");cfg=JSON.parse(dec.decode(un64(raw)));if(cfg.v!==3||!/^[a-f0-9]{32}$/.test(cfg.sid)||!/^[a-f0-9]{64}$/.test(cfg.key))throw Error("QR không hợp lệ");phoneId="tamda-phone-"+hex(16);token=hex(24);key=await crypto.subtle.importKey("raw",Uint8Array.from(cfg.key.match(/../g),x=>parseInt(x,16)),{name:"HMAC",hash:"SHA-256"},false,["sign","verify"]);delete cfg.key;history.replaceState(null,"",location.pathname);el("bridge").disabled=false;status("Nhấn Kết nối một lần");setInterval(probe,2000);setInterval(pollLan,3000);})().catch(e=>status("Khởi tạo thất bại: "+e.message+". Quét lại QR từ DEV-05.6; không mở địa chỉ trống."));
if("serviceWorker" in navigator){navigator.serviceWorker.register("./sw.js").then(()=>navigator.serviceWorker.ready).then(()=>{el("offline").textContent="Tài nguyên ngoại tuyến đã được lưu";}).catch(()=>{el("offline").textContent="Chưa lưu được tài nguyên ngoại tuyến";});}else el("offline").textContent="Trình duyệt không hỗ trợ bộ nhớ ngoại tuyến";
