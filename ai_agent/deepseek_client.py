import asyncio
import json
import os
from dataclasses import dataclass, field

from dotenv import dotenv_values
from openai import AsyncOpenAI

from ai_agent.prompts import SYSTEM, TOOLS, envelope, groq_envelope, sanitize
from backend.app.database import db


@dataclass
class Settings:
    key: str = field(default="", repr=False)
    base_url: str = "https://api.deepseek.com"
    model: str = "deepseek-flash"
    enabled: bool = True
    timeout: float = 12
    budget: float = 50
    provider: str = "deepseek"

    @classmethod
    def load(cls, provider=None):
        env = {**dotenv_values(db.ROOT / ".env"), **os.environ}

        def seconds(name, fallback):
            try:
                return min(50, max(.1, float(env.get(name, fallback))))
            except (ValueError, TypeError):
                return fallback

        provider = provider or env.get("LLM_PROVIDER", "groq").lower()
        if provider == "groq":
            return cls(provider="groq", key=env.get("GROQ_API_KEY") or "",
                       base_url="https://api.groq.com/openai/v1",
                       model=env.get("GROQ_MODEL") or "openai/gpt-oss-120b",
                       enabled=str(env.get("GROQ_ENABLED", "true")).lower() == "true",
                       timeout=seconds("GROQ_TIMEOUT", 12),
                       budget=seconds("INVESTIGATION_BUDGET_SECONDS", 50))
        if provider != "deepseek":
            raise ValueError("Unsupported LLM provider")
        return cls(key=env.get("DEEPSEEK_API_KEY") or "",
                   base_url=env.get("DEEPSEEK_BASE_URL") or cls.base_url,
                   model=env.get("DEEPSEEK_MODEL") or cls.model,
                   enabled=str(env.get("DEEPSEEK_ENABLED", "true")).lower() == "true",
                   timeout=seconds("DEEPSEEK_TIMEOUT", 12),
                   budget=seconds("INVESTIGATION_BUDGET_SECONDS", 50))

    @property
    def status(self):
        if not self.enabled:
            return "local_mode"
        return "key_required" if not self.key.strip() else "unavailable"


class LLMClient:
    def __init__(self, config=None):
        self.config = config or Settings.load()
        self.status = self.config.status
        self.reason = None

    async def complete(self, messages, timeout, tools=False):
        cfg = self.config
        options = {"tools": TOOLS} if tools else {}
        if cfg.provider == "groq":
            options.update(max_completion_tokens=2400, reasoning_effort="low")
        # Groq rejects JSON mode and tool definitions in the same request.
        if not tools or cfg.provider != "groq":
            options["response_format"] = {"type": "json_object"}
        try:
            async with AsyncOpenAI(api_key=cfg.key, base_url=cfg.base_url, timeout=timeout,
                                   max_retries=0) as client:
                response = await client.chat.completions.create(
                    model=cfg.model, messages=messages,
                    **options)
            message = response.choices[0].message
            if message.tool_calls:
                if not tools or len(message.tool_calls) > 4:
                    raise ValueError()
                return [(c.id, c.function.name, json.loads(c.function.arguments))
                        for c in message.tool_calls]
            data = json.loads(message.content)
            if not isinstance(data, dict):
                raise ValueError()
            self.status = "connected"
            return sanitize(data, cfg.key)
        except Exception as exc:
            self.status = "unavailable"
            code = getattr(exc, "status_code", None)
            self.reason = f"HTTP {code}" if code in (401, 402, 429) else type(exc).__name__
            raise RuntimeError(self.reason) from None

    async def test(self):
        if self.config.enabled and self.config.key.strip():
            self.status = "unavailable"
            self.reason = None
            try:
                answer = await asyncio.wait_for(self.complete(
                    [{"role": "user", "content": 'Return JSON {"ok":true}'}],
                    self.config.timeout), self.config.timeout)
                if answer.get("ok") is not True:
                    self.status, self.reason = "unavailable", "Unexpected response"
            except TimeoutError:
                self.reason = "timeout"
            except RuntimeError:
                pass
        return {"status": self.status, "reason": self.reason}

    async def analyze(self, facts, remaining, invoke):
        groq = self.config.provider == "groq"
        context = groq_envelope(facts) if groq else envelope(facts, self.config.key)
        prompt = SYSTEM
        if groq:
            prompt += (" Признаки уже вычислены локально. Используй их и ссылки на доказательства. "
                       "Верни JSON с вердиктом, соответствующим признакам. "
                       "При недостатке данных выбери needs_review. Для согласованной операции "
                       "выбери false_positive. При балле от 65 без согласования выбери attack. "
                       "Суммируй баллы. В findings укажи только предоставленные evidence_ids. "
                       "В recommended_actions верни пустой список, действия вычисляются локально.")
        messages = [{"role": "system", "content": prompt},
                    {"role": "user", "content": context}]
        allowed = {spec["function"]["name"] for spec in TOOLS}
        for turn in range(3):
            timeout = min(self.config.timeout, remaining() - 5)
            if timeout <= 0:
                raise TimeoutError()
            task = asyncio.create_task(self.complete(messages, timeout, not groq and turn < 2))
            try:
                done, _ = await asyncio.wait({task}, timeout=timeout)
                if not done:
                    raise TimeoutError()
                reply = task.result()
            finally:
                if not task.done():
                    task.cancel()
                    task.add_done_callback(lambda t: None if t.cancelled() else t.exception())
            if isinstance(reply, dict):
                return reply
            if groq or turn == 2 or not reply:
                raise ValueError("tool limit")
            if any(name not in allowed or args != {} for _, name, args in reply):
                raise ValueError("unknown tool or arguments")
            messages.append({"role": "assistant", "content": None, "tool_calls": [
                {"id": ident, "type": "function", "function": {"name": name, "arguments": "{}"}}
                for ident, name, _ in reply]})
            for ident, name, _ in reply:
                result = await invoke(name)
                messages.append({"role": "tool", "tool_call_id": ident,
                                 "content": envelope({name: result}, self.config.key)})
        raise ValueError("tool limit")


class DeepSeek(LLMClient):
    def __init__(self, config=None):
        super().__init__(config or Settings.load("deepseek"))
