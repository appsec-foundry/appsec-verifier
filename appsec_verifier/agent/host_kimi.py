"""`kimi` profile: Moonshot AI's OpenAI-compatible Chat Completions API with
MOONSHOT_API_KEY, tool-less, as one host behind HostPlanner (VER-015, VER-017,
VER-023, VER-060).

Each step is one POST to the fixed Chat Completions endpoint of the region
MOONSHOT_REGION names (`global`, the default, or `cn`), with no tools and
structured output for the step schema. Redirects are not followed, so the key
only ever goes to that endpoint. The cost is computed from the reported token
usage at the installed catalog prices (data/kimi-model-catalog.yaml) and
charged against the USD ceiling (VER-015); a model without a price there is
refused. `check_access` reads the model's metadata once, without generating,
for the pre-flight check (VER-032).
"""

from __future__ import annotations

from urllib.parse import quote

import httpx
import yaml

from ..version_info import resource_root
from .hosts import STOP_FAILURES, HostReply, HostUnavailable, check_model_name, png_base64
from .steps import STEP_SCHEMA, strict_json

# The only origins the key is sent to; MOONSHOT_REGION chooses one, nothing else can.
BASE_URLS = {"global": "https://api.moonshot.ai/v1", "cn": "https://api.moonshot.cn/v1"}
DEFAULT_REGION = "global"
DEFAULT_MODEL = "kimi-k2.5"
MAX_TOKENS = 16_000
# finish_reason -> the stop names the other hosts use (STOP_FAILURES); anything else is no answer.
_STOPS = {"length": "max_tokens", "content_filter": "refusal"}


def catalog_prices(name: str) -> tuple[str, dict]:
    """The model's id and prices from the installed catalog, or HostUnavailable: a model
    whose cost cannot be counted is not used."""
    check_model_name(name)
    with open(resource_root() / "data" / "kimi-model-catalog.yaml", encoding="utf-8") as fh:
        catalog = yaml.safe_load(fh) or {}
    model = (catalog.get("aliases") or {}).get(name, name)
    entry = (catalog.get("models") or {}).get(model)
    if not isinstance(entry, dict):
        known = sorted({*(catalog.get("aliases") or {}), *(catalog.get("models") or {})})
        raise HostUnavailable(f"model {name!r} has no price in data/kimi-model-catalog.yaml "
                              f"({', '.join(known)}), so its cost cannot be counted")
    return model, entry


def _post(url: str, headers: dict, body: dict, timeout: float) -> tuple[int, bytes]:
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        resp = client.post(url, headers=headers, json=body)
        return resp.status_code, resp.content


def _get(url: str, headers: dict, timeout: float) -> int:
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        return client.get(url, headers=headers).status_code


def _status_reason(status: int) -> str:
    return {401: "authentication_failed", 403: "authentication_failed", 404: "model_unavailable",
            429: "rate_limit"}.get(status, "server_error" if status >= 500 else "invalid_request")


def _count(value) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("invalid usage")
    return value


class KimiHost:
    label = "Moonshot API"
    profile = "kimi"
    api_billing = True      # costs are shown without --show-costs

    def __init__(self, *, model: str, prices: dict, api_key: str, base_url: str = BASE_URLS[DEFAULT_REGION],
                 post=_post, get=_get):
        self.model, self.prices, self._key, self._base = model, prices, api_key, base_url
        self._post, self._get = post, get
        self.version, self.auth = "", "API key"
        self.broken: str | None = None

    @classmethod
    def resolve(cls, *, model: str | None, environ, post=_post, get=_get) -> KimiHost:
        key = environ.get("MOONSHOT_API_KEY")
        if not key:
            raise HostUnavailable("the kimi profile needs MOONSHOT_API_KEY")
        region = environ.get("MOONSHOT_REGION") or DEFAULT_REGION
        if region not in BASE_URLS:
            raise HostUnavailable(f"MOONSHOT_REGION must be one of {', '.join(BASE_URLS)}")
        model_id, prices = catalog_prices(model or DEFAULT_MODEL)
        return cls(model=model_id, prices=prices, api_key=key, base_url=BASE_URLS[region], post=post, get=get)

    @property
    def endpoint(self) -> str:
        return f"{self._base}/chat/completions"

    def check_access(self, timeout: float) -> None:
        """One model metadata request: the API accepts the key and offers the model.
        Generates nothing (VER-032). Raises HostUnavailable with a fixed reason code."""
        try:
            status = self._get(f"{self._base}/models/{quote(self.model, safe='')}",
                               {"Authorization": f"Bearer {self._key}"}, timeout)
        except httpx.TimeoutException:
            raise HostUnavailable(f"model {self.model}: timeout") from None
        except httpx.HTTPError:
            raise HostUnavailable(f"model {self.model}: connection_failed") from None
        if status != 200:
            raise HostUnavailable(f"model {self.model}: {_status_reason(status)} (HTTP {status})")

    supports_images = True   # PNG screenshots of an evidence review (VER-042)

    def _cost(self, usage: dict) -> tuple[float, dict]:
        """USD for one response. Moonshot counts cached tokens inside prompt_tokens and
        reports them as `cached_tokens` (or `prompt_tokens_details.cached_tokens`);
        they are priced at the cache-hit rate, the rest at the input rate."""
        tokens_in, tokens_out = _count(usage["prompt_tokens"]), _count(usage["completion_tokens"])
        cached = usage.get("cached_tokens")
        if cached is None:
            cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens", 0)
        cached = _count(cached)
        if cached > tokens_in:
            raise ValueError("invalid cache usage")
        ordinary = tokens_in - cached
        usd = (ordinary * self.prices["input_usd_per_million"]
               + cached * self.prices["cache_read_usd_per_million"]
               + tokens_out * self.prices["output_usd_per_million"]) / 1_000_000
        return usd, {"input_tokens": ordinary, "output_tokens": tokens_out,
                     "cache_read_input_tokens": cached, "cache_creation_input_tokens": 0}

    def call(self, system: str, prompt: str, timeout: float, budget, *, schema=None, images=()) -> HostReply:
        user = prompt if not images else [
            {"type": "text", "text": prompt},
            *({"type": "image_url", "image_url": {"url": "data:image/png;base64," + png_base64(image)}}
              for image in images)]
        body = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": MAX_TOKENS,
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "verification_step", "strict": True,
                "schema": schema if schema is not None else STEP_SCHEMA}},
        }
        try:
            status, data = self._post(self.endpoint, {"Authorization": f"Bearer {self._key}"}, body, timeout)
        except httpx.TimeoutException:
            return HostReply(error="timeout")
        except httpx.HTTPError:
            return HostReply(error="connection_failed")
        if status != 200:
            return HostReply(error=f"{_status_reason(status)} (HTTP {status})")
        try:
            response = strict_json(data.decode("utf-8"))
            usd, usage = self._cost(response["usage"])
        except (ValueError, KeyError, TypeError, UnicodeError, AttributeError):
            return HostReply(error="invalid_response")
        try:
            choices = response["choices"]
            if not isinstance(choices, list) or len(choices) != 1 or not isinstance(choices[0], dict):
                raise ValueError("not one choice")
            finish = choices[0].get("finish_reason")
            if finish in _STOPS:
                # A stop is named as on the other hosts and not repeated (VER-015); no provider text is kept.
                return HostReply(usd=usd, error=STOP_FAILURES[_STOPS[finish]], usage=usage)
            message = choices[0]["message"]
            if finish != "stop" or message.get("refusal") or message.get("tool_calls"):
                raise ValueError("no plain answer")
            content = message["content"]
            if not isinstance(content, str):
                raise ValueError("no text answer")
            step = strict_json(content)
        except (ValueError, KeyError, TypeError, AttributeError):
            return HostReply(usd=usd, error="invalid_response", usage=usage)
        return HostReply(step=step, usd=usd, usage=usage)
