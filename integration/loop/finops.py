"""How much the AI costs: tokens, money and time, per module, against a budget (SRS E05-01).

Every call to a model goes through meter(); the meter records the tokens (from the provider's usage, or estimated
from the text length when the provider gives none), the latency, and the money at a fixed price per million tokens.
Each module has a token budget; over_budget() lists the ones that went past it. The numbers are shown on the
admin view of the platform. No real key is needed: a run with no model simply records no calls.
"""
import time
from collections import defaultdict

# a fixed, published-style price so the cost is reproducible (US dollars per 1,000,000 tokens)
PRICE_IN, PRICE_OUT = 5.0, 15.0
CHARS_PER_TOKEN = 4  # rough estimate when the provider does not report usage


def estimate_tokens(text):
    return max(1, len(text or "") // CHARS_PER_TOKEN)


class FinOps:
    def __init__(self, budgets=None):
        """budgets: {module: token budget}. A module with no budget is only reported, never flagged."""
        self.budgets = budgets or {"red_planner": 20000, "blue_brief": 40000, "grc_mapper": 40000}
        self.calls = defaultdict(lambda: {"calls": 0, "tokens_in": 0, "tokens_out": 0, "ms": 0, "estimated": False})

    def meter(self, module, call, *, prompt=""):
        """Run `call()` (which makes the model request) and record what it cost. Returns call()'s result.
        Uses the provider's token usage when it reports any, otherwise estimates from the text length."""
        start = time.monotonic()
        result = call()
        ms = int((time.monotonic() - start) * 1000)
        usage = getattr(result, "usage", None)
        if usage and getattr(usage, "input_tokens", 0):
            self.record(module, usage.input_tokens, getattr(usage, "output_tokens", 0), ms)
        else:
            self.record(module, estimate_tokens(prompt), estimate_tokens(str(result)), ms, estimated=True)
        return result

    def record(self, module, tokens_in, tokens_out, ms, estimated=False):
        """Record a cost directly (for a call made elsewhere, e.g. through the SDK)."""
        row = self.calls[module]
        row["calls"] += 1
        row["tokens_in"] += tokens_in
        row["tokens_out"] += tokens_out
        row["ms"] += ms
        row["estimated"] = row["estimated"] or estimated

    def cost(self, row):
        return round(row["tokens_in"] / 1e6 * PRICE_IN + row["tokens_out"] / 1e6 * PRICE_OUT, 4)

    def report(self):
        rows = []
        for module, row in sorted(self.calls.items()):
            tokens = row["tokens_in"] + row["tokens_out"]
            budget = self.budgets.get(module)
            rows.append({"module": module, "calls": row["calls"], "tokens": tokens,
                         "avg_latency_ms": round(row["ms"] / row["calls"]) if row["calls"] else 0,
                         "cost_usd": self.cost(row), "budget_tokens": budget,
                         "over_budget": bool(budget and tokens > budget), "estimated": row["estimated"]})
        return rows

    def over_budget(self):
        return [r["module"] for r in self.report() if r["over_budget"]]

    def total_cost(self):
        return round(sum(self.cost(r) for r in self.calls.values()), 4)
