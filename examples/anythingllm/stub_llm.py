"""A stand-in LLM (OpenAI chat API) that repeats the prompt it was given.

AnythingLLM only searches as part of a chat, and a chat needs a model. This one
costs nothing, answers at once, and is the strictest possible test: whatever
text the app puts in the prompt comes back in the answer.

    python stub_llm.py [address] [port]     # default 127.0.0.1 8790
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, content_type, data):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 - the model list
        self._send("application/json", json.dumps({"data": [{"id": "stub"}]}).encode())

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        text = "\n".join(
            m["content"] if isinstance(m.get("content"), str) else json.dumps(m.get("content"))
            for m in body.get("messages", [])
        )
        base = {"id": "stub", "model": "stub", "created": 0}
        if not body.get("stream"):
            message = {"role": "assistant", "content": text}
            choice = {"index": 0, "message": message, "finish_reason": "stop"}
            reply = {**base, "object": "chat.completion", "choices": [choice]}
            return self._send("application/json", json.dumps(reply).encode())
        events = [
            {"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": None},
            {"index": 0, "delta": {}, "finish_reason": "stop"},
        ]
        lines = [
            "data: " + json.dumps({**base, "object": "chat.completion.chunk", "choices": [e]})
            for e in events
        ]
        self._send("text/event-stream", ("\n\n".join([*lines, "data: [DONE]"]) + "\n\n").encode())


if __name__ == "__main__":
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8790
    print(f"stub LLM on http://{host}:{port}/v1", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
