#!/usr/bin/env python3
"""Bot engine on the Python `websockets` library, for VBG-025 (WebSocket
half): does our WebSocket client (vbg/ws, RFC 6455 written from scratch) work
with a widely used server? Test tool, not product code (D-22).

Same scripted bot as grpcio_bot.py: a 0.5 s beep, then echo; DTMF 9 asks for
a transfer (--mode, default bridge) to --transfer, 8 attended, 7 refer, #
hangs up. One JSON line per ended session on stdout (counts and reasons).

  python3 ws_bot.py --listen 127.0.0.1:8090 --token t0k --transfer sip:agent@127.0.0.1:5298
  add --tls-cert C --tls-key K [--tls-client-ca CA] for wss:// (BTL-010; with a CA, client certificates are required)
"""
import argparse, asyncio, json, math, ssl, struct, sys


def beep(ms):
    n = ms * 8 - (ms * 8) % 160
    return b"".join(struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / 8000))) for i in range(n))


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:8090")
    ap.add_argument("--token", default="")
    ap.add_argument("--transfer", default="")
    ap.add_argument("--mode", default="bridge")
    ap.add_argument("--tls-cert", default="")
    ap.add_argument("--tls-key", default="")
    ap.add_argument("--tls-client-ca", default="")
    a = ap.parse_args()
    ctx = None
    if a.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(a.tls_cert, a.tls_key)
        if a.tls_client_ca:
            ctx.load_verify_locations(a.tls_client_ca)
            ctx.verify_mode = ssl.CERT_REQUIRED
    import websockets
    from websockets.asyncio.server import serve
    count = [0]

    def check(connection, request):
        if request.path != "/v0/session":
            return connection.respond(404, "no such path\n")
        if a.token and request.headers.get("Authorization") != "Bearer " + a.token:
            return connection.respond(401, "bad token\n")
        return None

    async def session(ws):
        rec = {"transport": "websockets", "frames_in": 0, "frames_out": 0, "digits": 0, "marks": 0, "transfer_results": 0,
               "end": None, "subprotocol": ws.subprotocol}
        so = getattr(getattr(ws, "transport", None), "get_extra_info", lambda _k: None)("ssl_object")
        if so is not None:
            rec["tls"], rec["client_cert"] = so.version(), bool(so.getpeercert())
        try:
            first = json.loads(await ws.recv())
            if first.get("type") != "start":
                await ws.close(1008, "start first")
                return
            rec["start_version"], rec["start_audio_rate"] = first.get("version"), (first.get("audio") or {}).get("rate")
            b = beep(500)
            rec["frames_out"] += len(b) // 320
            await ws.send(b)
            async for m in ws:
                if isinstance(m, bytes):
                    rec["frames_in"] += 1
                    rec["frames_out"] += 1
                    await ws.send(m)  # echo
                    continue
                j = json.loads(m)
                t = j.get("type")
                if t == "dtmf":
                    rec["digits"] += 1
                    d = j.get("digit")
                    if d == "#":
                        await ws.send(json.dumps({"type": "hangup", "reason": "caller pressed #"}))
                    elif d in ("7", "8", "9"):
                        mode = {"7": "refer", "8": "attended", "9": a.mode}[d]
                        await ws.send(json.dumps({"type": "transfer", "target": a.transfer, "mode": mode}))
                    elif d == "1":
                        await ws.send(json.dumps({"type": "mark", "name": "m1"}))
                elif t == "mark":
                    rec["marks"] += 1
                elif t == "transfer_result":
                    rec["transfer_results"] += 1
                    rec.setdefault("transfer_ok", bool(j.get("ok")))
                    rec.setdefault("transfer_code", j.get("sip_code", 0))
                elif t == "end":
                    rec["end"] = j.get("reason")
                    break
        except websockets.ConnectionClosed as e:
            rec["closed"] = e.rcvd.code if e.rcvd else None
        count[0] += 1
        rec["session"] = count[0]
        print(json.dumps(rec), flush=True)

    host, port = a.listen.rsplit(":", 1)
    async with serve(session, host, int(port), subprotocols=["vbgw.v0"], process_request=check, compression=None, ssl=ctx):
        print("websockets bot listening on", a.listen, "websockets", websockets.__version__, "tls" if ctx else "plain", file=sys.stderr, flush=True)
        await asyncio.get_running_loop().create_future()


if __name__ == "__main__":
    asyncio.run(main())
