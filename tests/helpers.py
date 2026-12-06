import json


class FakeBedrock:
    def __init__(self, *replies, tokens=10):
        self.replies, self.calls, self.tokens = list(replies), [], tokens

    def converse(self, **kw):
        self.calls.append(kw)
        r = self.replies.pop(0)
        text = r if isinstance(r, str) else json.dumps(r)
        return {"output": {"message": {"content": [{"text": text}]}}, "usage": {"inputTokens": self.tokens, "outputTokens": self.tokens}}
