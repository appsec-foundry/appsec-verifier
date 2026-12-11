"""`claude` profile: Claude CLI (`claude -p`) with its login or external
credentials, as AppSec Analyzer uses it (VER-023, VER-028). The counterpart is
the Analyzer's `scripts/runtime/analyst_host.py`; this profile is stricter
(`--setting-sources ""`, `--permission-mode dontAsk`) and stays so.

Each step is one `claude -p` call without built-in tools, MCP servers, settings,
customizations, skills or session persistence, in an empty working directory.
Every call checks the session's init event: any tool besides StructuredOutput,
an MCP server, or a permission denial counts as a confinement breach. The cost
the CLI reports is charged in USD; with a subscription login it is the
API-equivalent value, not a charge, and the console shows it only with
--show-costs. A stop the model reports instead of an answer, such as a
refusal, is named as with anthropic-api and not repeated (VER-015); the
category the CLI reports for a refusal, such as `cyber`, goes with it. When the
CLI's fallback model answered after a refusal, the action log names that model
and the category (VER-017). As in
AppSec Analyzer, the CLI bills the API when ANTHROPIC_API_KEY is set or its
login reports an API key or a cloud provider.

With a model gateway (VER-070) the CLI sends its calls to the operator's
gateway, such as LiteLLM, instead of Anthropic: ANTHROPIC_BASE_URL names it,
ANTHROPIC_AUTH_TOKEN is its key, and no Anthropic key, OAuth token or login is
passed on. The model is the gateway's name for it, given with --model. The CLI's
own price list does not know such a model, so the cost of a call is the reported
token counts at the prices the operator gave (USD per million tokens, every
input token at the input price); a call without token counts stops the run,
since its cost cannot be counted. An answer the CLI's fallback model gave after
a refusal is not used: a gateway run is a run of the chosen model only.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit

from .hosts import (
    STOP_FAILURES,
    HostReply,
    HostUnavailable,
    call_process,
    check_model_name,
    classify,
    host_env,
    model_id,
    png_base64,
    refusal_category,
    run_process,
    usage_counts,
)
from .steps import STEP_SCHEMA

DEFAULT_MODEL = "claude-sonnet-5-5"
_SUBTYPE = re.compile(r"error_[a-z_]{1,40}")
_ALLOWED_SESSION_TOOLS = {"StructuredOutput"}   # the tool --json-schema adds; nothing else
# ANTHROPIC_API_KEY and CLAUDE_CODE_OAUTH_TOKEN pass through: like Analyzer, the
# CLI uses them when set and its own login otherwise.
_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "TMPDIR", "CLAUDE_CONFIG_DIR",
        "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN")
# With a gateway (VER-070) only its key passes; Anthropic's credentials stay out of reach of the gateway.
GATEWAY_TOKEN_ENV = "ANTHROPIC_AUTH_TOKEN"
_GATEWAY_ENV = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "TMPDIR", "CLAUDE_CONFIG_DIR", GATEWAY_TOKEN_ENV)
# The CLI's names for its model tiers; all point at the chosen model, so no call names a Claude model.
_GATEWAY_MODEL_ENV = ("ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
                      "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL")
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}
_PRICED_INPUT = ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")
MAX_PRICE_USD_PER_MILLION = 1000.0


def gateway_url(value: str) -> str:
    """The gateway's base URL as given, checked: https, or http only on this machine; no user, password, query or
    fragment, so the URL is safe to show and report (VER-070)."""
    try:
        parts = urlsplit(value.strip())
        port = parts.port
    except (AttributeError, ValueError):
        raise HostUnavailable("--model-gateway needs a URL such as https://litellm.example:4000") from None
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("https", "http") or not host:
        raise HostUnavailable("--model-gateway needs a URL such as https://litellm.example:4000")
    if parts.scheme == "http" and host not in _LOOPBACK:
        raise HostUnavailable("--model-gateway needs https, except on this machine (localhost)")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise HostUnavailable("--model-gateway takes no user, password, query or fragment; "
                              f"its key comes from {GATEWAY_TOKEN_ENV}")
    netloc = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{netloc}{f':{port}' if port else ''}{parts.path.rstrip('/')}"


def model_prices(value: str) -> tuple[float, float]:
    """`IN,OUT`: USD per million input and output tokens, as --model-price gives them (VER-070)."""
    try:
        prices = tuple(float(x) for x in value.split(","))
    except (AttributeError, ValueError):
        prices = ()
    if len(prices) != 2 or not all(0 <= p <= MAX_PRICE_USD_PER_MILLION for p in prices):
        raise HostUnavailable("--model-price needs USD per million input and output tokens, e.g. 0.6,2.5")
    return prices


class ClaudeHost:
    label = "Claude CLI"
    profile = "claude"

    def __init__(self, binary: str, version: str, *, model: str, auth: str, environ, run=run_process,
                 api_billing: bool = False, gateway: dict | None = None):
        self.binary, self.version, self.model, self.auth = binary, version, model, auth
        self.api_billing = api_billing
        self.gateway = gateway        # {"url": ..., "prices": (input, output)} or None (VER-070)
        if gateway:
            self.env = host_env(environ, _GATEWAY_ENV)
            self.env["ANTHROPIC_BASE_URL"] = gateway["url"]
            self.env.update(dict.fromkeys(_GATEWAY_MODEL_ENV, model))
            self.caps_call_cost = False    # the CLI prices other models by its own list, so it gets no allowance
        else:
            self.env = host_env(environ, _ENV)
        self.env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        self.run = run
        self.broken: str | None = None

    @classmethod
    def resolve(cls, *, model: str | None, environ, which=shutil.which, run=run_process,
                gateway: dict | None = None) -> ClaudeHost:
        if gateway:
            if not model:
                raise HostUnavailable("--model-gateway needs --model, the gateway's name for the model")
            if not environ.get(GATEWAY_TOKEN_ENV):
                raise HostUnavailable(f"--model-gateway needs the gateway's key in {GATEWAY_TOKEN_ENV}")
            gateway = {"url": gateway_url(gateway["url"]), "prices": tuple(gateway["prices"])}
        model = check_model_name(model or DEFAULT_MODEL)
        binary = which("claude")
        if not binary:
            raise HostUnavailable("Claude CLI (`claude`) was not found on PATH")
        env = host_env(environ, _GATEWAY_ENV if gateway else _ENV)
        api_billing = False
        try:
            with tempfile.TemporaryDirectory(prefix="appsec-verifier-claude-check-") as cwd:
                code, out, _ = run([binary, "--version"], input="", cwd=cwd, env=env, timeout=30)
                version = out.strip() if code == 0 else ""
                if gateway:
                    auth, api_billing = "gateway key", True     # the gateway bills; its key is the login
                elif env.get("ANTHROPIC_API_KEY"):
                    auth, api_billing = "API key", True
                elif env.get("CLAUDE_CODE_OAUTH_TOKEN"):
                    auth = "OAuth token"
                else:
                    code, out, _ = run([binary, "auth", "status", "--json"], input="", cwd=cwd, env=env, timeout=30)
                    status = json.loads(out or "{}")
                    if not (isinstance(status, dict) and status.get("loggedIn") is True):
                        raise HostUnavailable("Claude CLI is not logged in; run `claude auth login`")
                    auth = "login"
                    api_billing = bool(status.get("apiKeySource")) or status.get("apiProvider") not in (
                        None, "firstParty")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise HostUnavailable(f"could not query Claude CLI: {type(exc).__name__}") from exc
        return cls(binary, version, model=model, auth=auth, environ=environ, run=run, api_billing=api_billing,
                   gateway=gateway)

    supports_images = True   # through --input-format stream-json, for an evidence review (VER-042)
    caps_call_cost = True    # --max-budget-usd stops a call at the allowance it is given (VER-015, VER-065)

    def command(self, system: str, max_usd: float | None, *, schema=None, images=False) -> list[str]:
        return [
            self.binary, "-p",
            "--model", self.model,
            "--safe-mode",                      # no CLAUDE.md, skills, plugins, hooks, MCP servers, agents
            "--restricted",                     # no command- or code-running tools
            "--tools", "",                      # no built-in tools at all
            "--strict-mcp-config",              # no MCP servers (none are passed)
            "--setting-sources", "",            # no user/project/local settings
            "--disable-slash-commands",
            "--no-session-persistence",         # no transcript on disk
            "--permission-mode", "dontAsk",
            "--permission-prompts", "none",     # anything that would prompt is denied
            "--output-format", "stream-json", "--verbose",
            *(["--input-format", "stream-json"] if images else []),   # one user message with image blocks
            "--json-schema", json.dumps(schema if schema is not None else STEP_SCHEMA),
            "--system-prompt", system,
            *(["--max-budget-usd", f"{max_usd:.2f}"] if max_usd is not None and not self.gateway else []),
        ]

    def call(self, system: str, prompt: str, timeout: float, budget, *, schema=None, images=()) -> HostReply:
        if images:
            prompt = json.dumps({"type": "user", "message": {"role": "user", "content": [
                *({"type": "image", "source": {"type": "base64", "media_type": "image/png",
                                               "data": png_base64(image)}} for image in images),
                {"type": "text", "text": prompt}]}}) + "\n"
        with tempfile.TemporaryDirectory(prefix="appsec-verifier-claude-") as cwd:
            result = call_process(self, self.command(system, budget.call_allowance(), schema=schema,
                                                     images=bool(images)),
                                  input=prompt, cwd=cwd, timeout=timeout)
        if isinstance(result, HostReply):
            return result
        code, out, err = result
        try:
            init, final, refused, fallback = _events(out)
        except ValueError:
            return HostReply(error="output is not JSON lines")
        usage = usage_counts((final or {}).get("usage"))
        if self.gateway:
            usd = self._gateway_cost(usage)
            if usd is None and final is not None:
                self.broken = "the gateway reported no token counts, so the cost of its calls cannot be counted"
        else:
            cost = (final or {}).get("total_cost_usd")
            usd = float(cost) if isinstance(cost, int | float) and not isinstance(cost, bool) else None
        breach = _breach(init, final)
        if breach:
            return HostReply(usd=usd, breach=breach, usage=usage)
        if code != 0 or final is None or final.get("is_error"):
            stop = (final or {}).get("stop_reason")
            if refused is not None or stop == "refusal":
                # The model or its safeguard declined and no fallback answered; the stream names the category.
                kind = f"{refused}, " if refused else ""
                return HostReply(usd=usd, error=f"{STOP_FAILURES['refusal']} ({kind}exit {code})", usage=usage)
            if isinstance(stop, str) and stop in STOP_FAILURES:
                # The model's own stop, as anthropic-api names it: on a refusal after its structured answer the CLI
                # drops the answer and reports subtype success with is_error (Claude CLI 2.1.330).
                return HostReply(usd=usd, error=f"{STOP_FAILURES[stop]} (exit {code})", usage=usage)
            subtype = (final or {}).get("subtype")
            detail = " ".join(str(x) for x in (subtype, (final or {}).get("result"), err) if x)
            # The CLI's own error kind (e.g. error_max_turns) says why; a fixed token, never provider prose.
            kind = f"{subtype}, " if isinstance(subtype, str) and _SUBTYPE.fullmatch(subtype) else ""
            return HostReply(usd=usd, error=f"{classify(detail)} ({kind}exit {code})", usage=usage)
        if init is None:
            return HostReply(usd=usd, error="session did not report its tool set", usage=usage)
        if self.gateway and fallback is not None:
            # The chosen model refused and another answered; a gateway run uses the chosen model only (VER-070).
            kind = f"{fallback['refusal_category']}, " if fallback.get("refusal_category") else ""
            return HostReply(usd=usd, error=f"{STOP_FAILURES['refusal']} ({kind}fallback answer not used)",
                             usage=usage)
        if self.gateway and usd is None:
            return HostReply(error="cost_unknown (no token counts)", usage=usage)
        return HostReply(step=final.get("structured_output"), usd=usd, usage=usage, fallback=fallback)


    def _gateway_cost(self, usage: dict | None) -> float | None:
        """USD of one gateway call from its token counts (VER-070); None without them."""
        if not usage or "input_tokens" not in usage or "output_tokens" not in usage:
            return None
        price_in, price_out = self.gateway["prices"]
        tokens_in = sum(usage.get(field, 0) for field in _PRICED_INPUT)
        return (tokens_in * price_in + usage["output_tokens"] * price_out) / 1_000_000


def _events(stdout: str) -> tuple[dict | None, dict | None, str | None, dict | None]:
    """The init and result events, the category of a refusal no later turn or fallback model overcame ("" when
    the CLI names none, None without a refusal), and the fallback model that answered after a refusal."""
    init = final = refused = fallback = None
    for line in stdout.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        if not isinstance(event, dict):
            continue
        kind, subtype = event.get("type"), event.get("subtype")
        if kind == "system" and subtype == "init":
            init = event
        elif kind == "result":
            final = event
        elif kind == "system" and subtype == "model_refusal_no_fallback":
            refused = refusal_category(event.get("api_refusal_category")) or ""
        elif kind == "system" and subtype == "model_refusal_fallback":
            refused = None
            category = refusal_category(event.get("api_refusal_category"))
            fallback = {"fallback_model": model_id(event.get("fallback_model")) or "unknown",
                        **({"refusal_category": category} if category else {})}
        elif kind == "assistant" and isinstance(event.get("message"), dict):
            stop = event["message"].get("stop_reason")
            details = event["message"].get("stop_details")
            if stop == "refusal":
                refused = refusal_category(details.get("category") if isinstance(details, dict) else None) or ""
            elif stop is not None:
                refused = None       # a later complete turn overcame the refusal
    return init, final, refused, fallback


def _breach(init: dict | None, final: dict | None) -> str | None:
    if init is not None:
        tools = init.get("tools")
        if not isinstance(tools, list):
            return "the session did not report its tool set"
        extra = set(map(str, tools)) - _ALLOWED_SESSION_TOOLS
        if extra:
            return f"the session offered tools {sorted(extra)}"
        if init.get("mcp_servers"):
            return "the session loaded MCP servers"
    if final is not None and final.get("permission_denials"):
        return "the session attempted a tool call"
    return None
