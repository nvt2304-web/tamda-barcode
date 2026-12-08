const el = id => document.getElementById(id);
const status = s => el("status").textContent = s;
const enc = new TextEncoder();

const hex = n => Array.from(
    crypto.getRandomValues(new Uint8Array(n)),
    b => b.toString(16).padStart(2,"0")
).join("");

const valid = s =>
    typeof s === "string" &&
    /^TAMDA-TEST-[\p{L}\p{N} ._|-]{1,80}$/u.test(s);

let cfg, key, peer, conn, scanner;
let authenticated = false;
let connecting = false;
let pending = null;
let blocked = false;
let armed = false;
let sequence = 0;
let count = 0;
let lastPong = 0;
let lastCode = "";
let started = false;
let recoveryTimer = null;
let stablePeerId = null;
let resumeTimer = null;
let connectedAt = 0;
let localNonce = "";
let remoteNonce = "";

const options = {
    host: "0.peerjs.com",
    port: 443,
    path: "/",
    secure: true,
    config: {
        iceServers: [],
        iceTransportPolicy: "all"
    },
    debug: 0
};

async function sign(s) {
    const bytes = new Uint8Array(
        await crypto.subtle.sign(
            "HMAC", key, enc.encode(s)
        )
    );
    return Array.from(
        bytes,
        b => b.toString(16).padStart(2,"0")
    ).join("");
}

function fingerprint(sdp) {
    const matches = [
        ...sdp.matchAll(
            /^a=fingerprint:sha-256 ([A-Fa-f0-9:]+)\r?$/gm
        )
    ];
    const values = [...new Set(
        matches.map(m => m[1].toUpperCase())
    )];
    if (values.length !== 1) {
        throw Error("DTLS fingerprint invalid");
    }
    return values[0];
}

function transcript(c, role) {
    const p = c.peerConnection;
    const a = fingerprint(p.localDescription.sdp);
    const b = fingerprint(p.remoteDescription.sdp);

    const fp = [a,b].sort().join("|");
    const nonces = [
        localNonce,remoteNonce
    ].sort().join("|");

    return [
        "TAMDA057",cfg.sid,role,fp,nonces
    ].join("|");
}

async function direct(c) {
    const p = c.peerConnection;
    const pair = p.sctp?.transport?.iceTransport
        ?.getSelectedCandidatePair?.();

    if (pair) {
        return pair.local.type === "host" &&
               pair.remote.type === "host";
    }

    const stats = await p.getStats();

    const t = [...stats.values()].find(
        x => x.type === "transport" &&
             x.selectedCandidatePairId
    );

    const v = t && stats.get(
        t.selectedCandidatePairId
    );

    return !!v &&
        stats.get(v.localCandidateId)
            ?.candidateType === "host" &&
        stats.get(v.remoteCandidateId)
            ?.candidateType === "host";
}

async function local(path, data = {}) {
    const r = await fetch(path, {
        method: "POST",
        cache: "no-store",
        headers: {
            "Content-Type": "application/json",
            "X-TAMDA-Token": cfg.token
        },
        body: JSON.stringify(data)
    });

    if (!r.ok) throw Error("Local receiver rejected");
    return await r.json();
}

function cameraStop() {
    if (scanner) {
        scanner.destroy();
        scanner = null;
    }
}

function controls(on) {
    armed = on;
    el("send").disabled = !on || !!pending;
    el("camera").disabled = !on;

    if (!on) cameraStop();
}

function resetConnection(message) {

    diagnostic(message);

    pingNonce = "";
    pingSentAt = 0;
    authenticated = false;
    connecting = false;

    if (pending) {
        blocked = true;
        pending = null;
    }

    controls(false);

    const old = conn;
    conn = null;

    if (old) old.close();

    if (cfg.role === "pc") {
        local("/pause").catch(() => {});
    }

    status(blocked
        ? "Result uncertain. Restart session."
        : message);
}

function bind(c) {

    if (conn) {
        c.close();
        return;
    }

    conn = c;
    connecting = true;
    authenticated = false;
    localNonce = hex(16);
    remoteNonce = "";
    connectedAt = Date.now();

    c.on("open", () => {
        if (conn !== c) return;

        connectedAt = Date.now();

        status("DATA CHANNEL OPEN - authenticating");

        c.send({
            type: "hello",
            nonce: localNonce
        });
    });

    c.on("close", () => {
        if (conn === c) {
            resetConnection("DataChannel closed");
        }
    });

    c.on("error", () => {
        if (conn === c) {
            resetConnection("DataChannel error");
        }
    });

    c.on("data", async m => {

        if (conn !== c ||
            !m ||
            typeof m !== "object") return;

        try {

            if (m.type === "hello") {

                if (!/^[a-f0-9]{32}$/.test(m.nonce) ||
                    remoteNonce) {
                    throw Error("Invalid hello");
                }

                remoteNonce = m.nonce;

                if (!await direct(c)) {
                    throw Error("Direct ICE not verified");
                }

                const proof = await sign(
                    transcript(c,cfg.role)
                );

                if (conn !== c) return;

                c.send({type:"proof",proof});
                return;
            }

            if (m.type === "proof") {

                const role = cfg.role === "pc"
                    ? "phone" : "pc";

                if (!remoteNonce ||
                    !await direct(c)) {
                    throw Error("Authentication rejected");
                }

                const expected = await sign(
                    transcript(c,role)
                );

                if (m.proof !== expected) {
                    throw Error("Authentication rejected");
                }

                if (conn !== c) return;

                authenticated = true;
                connecting = false;
                lastPong = Date.now();

                status("AUTHENTICATED - DIRECT P2P");

                return;
            }

            if (!authenticated ||
                !await direct(c) ||
                conn !== c) return;

            if (cfg.role === "pc" &&
                m.type === "ping") {

                const s = await local("/pulse");

                if (conn !== c) return;

                lastPong = Date.now();

                c.send({
                    type:"pong",
                    nonce:m.nonce,
                    armed:s.armed
                });

                status(s.armed
                    ? "P2P CONNECTED - READY"
                    : "P2P CONNECTED - PAUSED");

            } else if (
                cfg.role === "phone" &&
                m.type === "pong" &&
                pingNonce !== "" && m.nonce === pingNonce
            ) {

                lastPong = Date.now();
                lastLatency = Date.now() - pingSentAt;

                pingNonce = "";
                pingSentAt = 0;

                el("latency").textContent =
                    "Heartbeat: " + lastLatency + " ms";

                controls(m.armed === true && !blocked);

                status(blocked
                    ? "Result uncertain. Restart session."
                    : armed
                    ? "P2P CONNECTED - READY"
                    : "P2P CONNECTED - ARM WINDOWS");

            } else if (
                cfg.role === "pc" &&
                m.type === "scan"
            ) {

                if (!valid(m.code) ||
                    !/^[a-f0-9]{32}$/.test(m.id)) {
                    throw Error("Invalid test data");
                }

                const result = await local("/scan",{
                    id:m.id,
                    code:m.code
                });

                if (conn === c) {
                    c.send({
                        type:"ack",
                        id:m.id,
                        ok:result.ok === true
                    });
                }

            } else if (
                cfg.role === "phone" &&
                m.type === "ack" &&
                pending &&
                m.id === pending.id
            ) {

                pending = null;

                if (m.ok !== true) {
                    blocked = true;
                    controls(false);
                    status("Input rejected or uncertain");
                    return;
                }

                count++;
                el("count").textContent =
                    "Confirmed: "+count;

                controls(armed);
            }

        } catch {
            resetConnection(
                "Authentication or transport error"
            );
        }
    });
}

let pingNonce = "";
let pingSentAt = 0;
let failureReason = "None";
let lastLatency = 0;

function diagnostic(reason) {
    failureReason = reason;
    el("diagnostic").textContent =
        "Last interruption: " + reason;
}

function tick() {

    if (!started || !peer) return;

    if (cfg.role === "phone" && document.hidden) return;

    if (peer.destroyed) {
        resetConnection("Rebuilding signaling...");
        peer = null;
        started = false;
        start();
        return;
    }

    if (peer.disconnected) {
        try { peer.reconnect(); } catch {}
    }

    if (conn) {

        const now = Date.now();

        if (!authenticated &&
            now-connectedAt > 20000) {
            resetConnection("Handshake timeout - retrying");
            return;
        }

        if (authenticated &&
            now-lastPong > 15000) {
            resetConnection("Heartbeat lost - retrying");
            return;
        }

        if (authenticated &&
            conn.open &&
            cfg.role === "phone") {

            if (pingNonce) {

                if (Date.now() - pingSentAt > 8000) {
                    resetConnection("Heartbeat response timeout");
                }

                return;
            }

            pingNonce = hex(12);
            pingSentAt = Date.now();

            try {
                conn.send({
                    type:"ping",
                    nonce:pingNonce
                });
            } catch {
                resetConnection("Heartbeat send failed");
            }
        }

        return;
    }

    if (cfg.role === "phone" &&
        peer.open &&
        !connecting &&
        !blocked) {

        status("Connecting to Windows...");

        bind(peer.connect("tamda-"+cfg.sid,{
            reliable:true,
            serialization:"json"
        }));
    }
}

function start() {

    if (started) return;

    started = true;

    if (!stablePeerId) {
        stablePeerId = cfg.role === "pc"
            ? "tamda-"+cfg.sid
            : "tamda-phone-"+hex(16);
    }

    const id = stablePeerId;

    peer = new Peer(id,options);

    peer.on("open",() => {
        status("PEERSERVER REGISTERED");
        tick();
    });

    peer.on("connection",c => {
        if (cfg.role === "pc") bind(c);
        else c.close();
    });

    peer.on("error",e => {
        diagnostic("PeerJS: " + (e.type || "unknown"));
        status("PEER ERROR: "+e.type);
    });

    peer.on("disconnected",() => {
        status("Signaling disconnected - retrying");
    });

    clearInterval(recoveryTimer);

    recoveryTimer = setInterval(() => {
        try { tick(); } catch {}
    },3000);
}

async function send(code) {

    if (!armed || pending || blocked ||
        !authenticated || !conn?.open ||
        !valid(code)) return;

    const c = conn;

    const id = hex(16);

    pending = {id};

    el("send").disabled = true;

    try {

        if (!await direct(c) || conn !== c) {
            throw Error("Transport changed");
        }

        c.send({type:"scan",id,code});

        setTimeout(() => {
            if (pending?.id === id) {
                resetConnection("Input result uncertain");
            }
        },8000);

    } catch {
        resetConnection("Input result uncertain");
    }
}

el("connect").onclick = start;

el("send").onclick = () =>
    send("TAMDA-TEST-"+String(++sequence)
        .padStart(3,"0"));

el("camera").onclick = async () => {

    if (!armed || scanner) return;

    try {

        const {default:Q} = await import(
            "../vendor/qr-scanner.min.js"
        );

        if (!armed) return;

        scanner = new Q(el("preview"),r => {

            if (valid(r.data) &&
                r.data !== lastCode &&
                !pending &&
                armed) {

                lastCode = r.data;
                send(r.data);
            }

        },{
            preferredCamera:"environment",
            returnDetailedScanResult:true,
            maxScansPerSecond:5
        });

        await scanner.start();

    } catch {
        cameraStop();
        status("Camera unavailable");
    }
};

(async () => {

    const raw = location.hash.slice(1);

    if (!raw || raw.length > 2000) {
        throw Error("Scan pairing QR on Windows");
    }

    cfg = JSON.parse(
        new TextDecoder().decode(
            Uint8Array.from(
                atob(raw.replaceAll("-","+")
                    .replaceAll("_","/")),
                c => c.charCodeAt(0)
            )
        )
    );

    if (!["pc","phone"].includes(cfg.role) ||
        !/^[a-f0-9]{32}$/.test(cfg.sid) ||
        !/^[a-f0-9]{64}$/.test(cfg.key)) {
        throw Error("Invalid pairing");
    }

    key = await crypto.subtle.importKey(
        "raw",
        Uint8Array.from(
            cfg.key.match(/../g),
            x => parseInt(x,16)
        ),
        {name:"HMAC",hash:"SHA-256"},
        false,
        ["sign"]
    );

    delete cfg.key;

    history.replaceState(
        null,"",location.pathname
    );

    el("connect").disabled = false;

    status("READY TO CONNECT");

    if (cfg.role === "pc") start();

})().catch(e => status(e.message));

// AUTO_RECOVERY_0572

function recoverForeground() {

    if (!cfg || !started ||
        (cfg.role === "phone" && document.hidden)) {
        return;
    }

    clearTimeout(resumeTimer);

    resumeTimer = setTimeout(() => {

        if (cfg.role === "phone" && document.hidden) {
            return;
        }

        if (conn) {

            const state =
                conn.peerConnection?.connectionState;

            const expired = authenticated
                ? Date.now()-lastPong > 15000
                : Date.now()-connectedAt > 20000;

            if (
                expired ||
                ["failed","closed"].includes(state)
            ) {
                resetConnection(
                    "Restoring connection..."
                );
            }
        }

        try {
            tick();
        } catch {
            status("Waiting for recovery...");
        }

    },500);
}

document.addEventListener(
    "visibilitychange",
    () => {
        if (!document.hidden) {
            recoverForeground();
        }
    }
);

window.addEventListener(
    "online",
    recoverForeground
);

window.addEventListener(
    "pageshow",
    recoverForeground
);

window.addEventListener(
    "focus",
    recoverForeground
);


