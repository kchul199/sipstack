#!/usr/bin/env python3
"""Bot engine built on the official gRPC library (grpcio), for VBG-025: does
our gRPC client (vbg/grpc, standard library h2c) work with a real gRPC
server? Test tool, not product code (D-22).

The stubs are made from vbg/vbgw.proto at start with grpcio-tools.
Same scripted bot as test/botengine: a 0.5 s beep, then echo; DTMF 9 asks
for a bridge transfer to --transfer, 8 attended, 7 refer, # hangs up.
One JSON line per ended session on stdout (counts and reasons only).

  python3 grpcio_bot.py --listen 127.0.0.1:50051 --token t0k --transfer sip:agent@127.0.0.1:5298
  add --tls-cert C --tls-key K [--tls-client-ca CA] for grpcs:// (BTL-010; with a CA, client certificates are required)
"""
import argparse, json, math, os, struct, sys, tempfile, threading
from concurrent import futures

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.join(HERE, "..", "..", "vbg", "vbgw.proto")


def stubs():
    from grpc_tools import protoc
    out = tempfile.mkdtemp(prefix="vbgw-stubs-")
    inc = os.path.dirname(os.path.abspath(PROTO))
    rc = protoc.main(["protoc", "-I" + inc, "--python_out=" + out, "--grpc_python_out=" + out, os.path.abspath(PROTO)])
    if rc != 0:
        sys.exit("protoc failed")
    sys.path.insert(0, out)
    import vbgw_pb2, vbgw_pb2_grpc  # noqa: E402
    return vbgw_pb2, vbgw_pb2_grpc


def beep(ms):
    n = ms * 8 - (ms * 8) % 160
    return b"".join(struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / 8000))) for i in range(n))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1:50051")
    ap.add_argument("--token", default="")
    ap.add_argument("--transfer", default="")
    ap.add_argument("--mode", default="bridge", help="mode for DTMF 9")
    ap.add_argument("--tls-cert", default="")
    ap.add_argument("--tls-key", default="")
    ap.add_argument("--tls-client-ca", default="")
    a = ap.parse_args()
    import grpc
    pb, pbg = stubs()
    lock, count = threading.Lock(), [0]

    class Bot(pbg.BotServicer):
        def Session(self, requests, context):
            md = dict(context.invocation_metadata())
            if a.token and md.get("authorization") != "Bearer " + a.token:
                context.abort(grpc.StatusCode.UNAUTHENTICATED, "bad token")
            rec = {"transport": "grpcio", "frames_in": 0, "frames_out": 0, "digits": 0, "marks": 0, "transfer_results": 0, "end": None}
            sec = context.auth_context().get("transport_security_type")
            if sec:
                rec["tls"], rec["client_cert"] = sec[0].decode(), bool(context.peer_identities())
            first = next(requests, None)
            if first is None or first.WhichOneof("msg") != "start":
                context.abort(grpc.StatusCode.INVALID_ARGUMENT, "start first")
            st = first.start
            rec["start_version"], rec["start_audio_rate"] = st.version, st.audio.rate
            b = beep(500)
            rec["frames_out"] += len(b) // 320
            yield pb.BotMessage(audio=pb.Audio(pcm=b))
            for m in requests:
                kind = m.WhichOneof("msg")
                if kind == "audio":
                    rec["frames_in"] += 1
                    rec["frames_out"] += 1
                    yield pb.BotMessage(audio=pb.Audio(pcm=m.audio.pcm))  # echo
                elif kind == "dtmf":
                    rec["digits"] += 1
                    d = m.dtmf.digit
                    if d == "#":
                        yield pb.BotMessage(hangup=pb.Hangup(reason="caller pressed #"))
                    elif d in "789":
                        mode = {"7": "refer", "8": "attended", "9": a.mode}[d]
                        yield pb.BotMessage(transfer=pb.Transfer(target=a.transfer, mode=mode))
                    elif d == "1":
                        yield pb.BotMessage(mark=pb.Mark(name="m1"))
                elif kind == "mark":
                    rec["marks"] += 1
                elif kind == "transfer_result":
                    rec["transfer_results"] += 1
                    rec.setdefault("transfer_ok", m.transfer_result.ok)
                    rec.setdefault("transfer_code", m.transfer_result.sip_code)
                elif kind == "end":
                    rec["end"] = m.end.reason
                    break
            with lock:
                count[0] += 1
                rec["session"] = count[0]
                print(json.dumps(rec), flush=True)

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=16))
    pbg.add_BotServicer_to_server(Bot(), server)
    if a.tls_cert:
        rd = lambda p: open(p, "rb").read()
        ca = rd(a.tls_client_ca) if a.tls_client_ca else None
        creds = grpc.ssl_server_credentials([(rd(a.tls_key), rd(a.tls_cert))], root_certificates=ca, require_client_auth=ca is not None)
        port = server.add_secure_port(a.listen, creds)
    else:
        port = server.add_insecure_port(a.listen)
    if port == 0:
        sys.exit("cannot listen on " + a.listen)
    server.start()
    print("grpcio bot listening on", a.listen, "grpcio", grpc.__version__, "tls" if a.tls_cert else "plain", file=sys.stderr, flush=True)
    server.wait_for_termination()


if __name__ == "__main__":
    main()
