const el=id=>document.getElementById(id), status=s=>{el("status").textContent=s;};
let pc,channel,scanner,pending=false,timer,last=0,closed=false;
const valid=s=>typeof s==="string"&&/^TAMDA-TEST-[\p{L}\p{N} ._|-]{1,80}$/u.test(s)&&!/[\r\n]/.test(s);
let lastCode=null, sequence=0, count=0, beat=null, lastPong=0, ready=false;
let probing=false, probeId=null, probeAt=0, lostAt=0, everOnline=false;
const enc=new TextEncoder();
function controls(armed){ready=armed;el("send").disabled=!armed||pending;el("camera").disabled=!armed;el("reset").disabled=!armed;}
function suspend(){if(closed)return;if(!lostAt)lostAt=Date.now();controls(false);stopCamera();status("Đang phục hồi phiên LAN… Không nhập liệu.");}
async function probe(){
 if(closed||probing||!channel)return;
 if(channel.readyState==="closed"||pc.connectionState==="failed"||pc.connectionState==="closed"){stop("Phiên đã đóng. Mở lại bộ nhận và quét QR mới.");return;}
 const now=Date.now();
 if(everOnline&&now-lastPong>=18000)suspend();
 if(lostAt&&now-lostAt>=120000){stop("Không phục hồi được phiên. Mở lại bộ nhận và quét QR mới.");return;}
 if(channel.readyState!=="open"||!["connected","completed"].includes(pc.iceConnectionState)){if(everOnline)suspend();return;}
 if(probeId&&now-probeAt<4000)return;
 probing=true;
 try{if(!await direct()||closed){if(!closed&&everOnline)suspend();return;}
 probeId=Array.from(crypto.getRandomValues(new Uint8Array(12)),x=>x.toString(16).padStart(2,"0")).join("");probeAt=Date.now();
 channel.send("PING:"+probeId);
 }catch{if(!closed&&everOnline)suspend();}finally{probing=false;}
}

function b64(bytes){return btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");}
function un64(s){return Uint8Array.from(atob(s.replaceAll("-","+").replaceAll("_","/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));}
function hostOnly(sdp){const c=sdp.split(/\r?\n/).filter(x=>x.startsWith("a=candidate:"));return c.length>0&&c.every(x=>/ typ host(?: |$)/.test(x));}
function stopCamera(){if(scanner){scanner.destroy();scanner=null;}}
function stop(message){if(closed)return;closed=true;ready=false;clearInterval(beat);clearTimeout(timer);el("reset").disabled=true;stopCamera();if(pc)pc.close();el("send").disabled=true;el("camera").disabled=true;el("bridge").hidden=true;status(message);}
function gather(p){return new Promise((resolve,reject)=>{const done=()=>{clearTimeout(t);p.removeEventListener("icegatheringstatechange",check);resolve();};const check=()=>{if(p.iceGatheringState==="complete")done();};const t=setTimeout(()=>{p.removeEventListener("icegatheringstatechange",check);reject(new Error("ICE timeout"));},15000);p.addEventListener("icegatheringstatechange",check);check();});}
async function direct(){const ice=pc?.sctp?.transport?.iceTransport;const pair=ice?.getSelectedCandidatePair?.();if(pair)return pair.local.type==="host"&&pair.remote.type==="host";const s=await pc.getStats();const t=[...s.values()].find(x=>x.type==="transport"&&x.selectedCandidatePairId);const p=t&&s.get(t.selectedCandidatePairId);return !!p&&s.get(p.localCandidateId)?.candidateType==="host"&&s.get(p.remoteCandidateId)?.candidateType==="host";}
async function send(code){if(!ready||!valid(code))return;if(closed||pending||channel?.readyState!=="open"||Date.now()-last<2000)return;pending=true;el("send").disabled=true;try{if(!await direct()||closed||!ready||channel.readyState!=="open")throw Error("Không xác minh được kết nối trực tiếp");last=Date.now();channel.send(code);status("Đang chờ kết quả nhập");timer=setTimeout(()=>stop("Chưa xác định kết quả. Kiểm tra máy tính trước khi ghép nối lại."),8000);}catch(e){stop(e.message);}}
el("send").onclick=()=>send("TAMDA-TEST-"+String(++sequence).padStart(3,"0"));
el("reset").onclick=()=>{lastCode=null;};
el("camera").onclick=async()=>{try{if(scanner)return;const {default:QrScanner}=await import("../vendor/qr-scanner.min.js");if(closed||!ready||document.hidden)return;scanner=new QrScanner(el("preview"),r=>{if(ready&&!pending&&valid(r.data)&&r.data!==lastCode&&Date.now()-last>=2000){lastCode=r.data;send(r.data);}},{preferredCamera:"environment",returnDetailedScanResult:true,maxScansPerSecond:5});await scanner.start();el("cameraStatus").textContent="CAMERA: READY";}catch(e){stopCamera();el("cameraStatus").textContent="Không mở được bộ quét: "+e.message;}};
el("stop").onclick=()=>stop("Đã ngắt kết nối");
document.addEventListener("visibilitychange",()=>{if(document.hidden)stopCamera();else probe();});window.addEventListener("online",()=>probe());
window.addEventListener("pagehide",()=>stop("Đã đóng trang"));
async function main(){const raw=location.hash.slice(1);history.replaceState(null,"",location.pathname);if(!raw){status("Hãy quét mã ghép nối từ máy tính.");return;}if(raw.length>5000)throw Error("Mã ghép nối quá dài");const o=JSON.parse(new TextDecoder().decode(un64(raw)));if(o.v!==1||typeof o.sdp!=="string"||!hostOnly(o.sdp)||!/^[a-f0-9]{64}$/.test(o.key)||!/^[a-f0-9]{32}$/.test(o.sid)||!/^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)/.test(o.ip))throw Error("Mã ghép nối không hợp lệ");const oct=o.ip.split(".");if(oct.length!==4||oct.some(x=>!/^\d{1,3}$/.test(x)||Number(x)>255))throw Error("IP không hợp lệ");const key=await crypto.subtle.importKey("raw",Uint8Array.from(o.key.match(/../g),x=>parseInt(x,16)),{name:"HMAC",hash:"SHA-256"},false,["sign"]);pc=new RTCPeerConnection({iceServers:[]});pc.oniceconnectionstatechange=()=>{if(closed)return;if(everOnline&&["disconnected","failed"].includes(pc.iceConnectionState))suspend();probe();};pc.ondatachannel=e=>{if(closed||channel||e.channel.label!=="tamda-test"){e.channel.close();return;}channel=e.channel;channel.onopen=()=>{if(closed)return;el("bridge").hidden=true;lastPong=Date.now();controls(false);status("Đang xác minh kết nối LAN…");beat=setInterval(probe,2000);probe();};channel.onmessage=e=>{if(closed)return;if(typeof e.data==="string"&&e.data.startsWith("PONG:")){const p=e.data.split(":");if(p.length!==3||p[1]!==probeId||Date.now()-probeAt>6000||!["0","1"].includes(p[2]))return;probeId=null;lastPong=Date.now();everOnline=true;lostAt=0;controls(p[2]==="1");if(!ready)stopCamera();if(!pending)status(ready?"P2P CONNECTED – sẵn sàng":"P2P CONNECTED – nhấn START RECEIVING trên Windows");return;}if(!pending)return;if(e.data==="ACK-TEST"){clearTimeout(timer);pending=false;lastPong=Date.now();count++;el("count").textContent="Đã gửi thành công: "+count;el("send").disabled=!ready;status("Đã thực hiện nhập thử");}else if(e.data==="REJECT"){stop("Máy tính từ chối nhập. Kiểm tra trước khi thử lại.");}};channel.onclose=()=>stop("Phiên đã đóng. Mở lại bộ nhận và quét QR mới.");};await pc.setRemoteDescription({type:"offer",sdp:o.sdp});await pc.setLocalDescription(await pc.createAnswer());await gather(pc);if(closed)return;if(!hostOnly(pc.localDescription.sdp))throw Error("ICE không phù hợp");const answer=b64(enc.encode(pc.localDescription.sdp));const msg=o.sid+"."+answer;const mac=b64(new Uint8Array(await crypto.subtle.sign("HMAC",key,enc.encode(msg))));const url="http://"+o.ip+":18765/#"+msg+"."+mac;el("bridge").href=url;el("bridge").hidden=false;status("Nhấn xác nhận LAN, sau đó quay lại trang này.");}
main().catch(e=>stop("FAIL: "+e.message));