class BudgetExceeded(Exception):
    pass


class RunBudget:
    def __init__(self, max_tokens: int, max_steps: int, tokens: int = 0, steps: int = 0):
        self.max_tokens, self.max_steps = max_tokens, max_steps
        self.tokens, self.steps = tokens, steps

    @property
    def exhausted(self) -> bool:
        return self.tokens >= self.max_tokens or self.steps >= self.max_steps

    def charge(self, tokens: int) -> None:
        self.tokens += tokens
        if self.tokens > self.max_tokens:
            raise BudgetExceeded(f"token budget {self.max_tokens} exceeded")

    def step(self) -> None:
        self.steps += 1
        if self.steps > self.max_steps:
            raise BudgetExceeded(f"step budget {self.max_steps} exceeded")

    def to_dict(self) -> dict:
        return dict(max_tokens=self.max_tokens, max_steps=self.max_steps, tokens=self.tokens, steps=self.steps)

    @classmethod
    def from_dict(cls, d: dict) -> "RunBudget":
        return cls(**d)
