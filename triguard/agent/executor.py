"""
TriGuard Agent Executor - Three-phase analysis workflow
"""
import os
import time
from typing import Dict, List, Any, Optional, Annotated, Sequence
from typing_extensions import TypedDict
from pathlib import Path

from dotenv import dotenv_values

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage, AIMessage
from langchain_openai import ChatOpenAI
from langchain_anthropic import ChatAnthropic

from langgraph.graph import StateGraph, END
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode
from langgraph.errors import GraphRecursionError

from triguard.agent.state import AlertContext
from triguard.agent.tools import get_all_tools, set_tool_context
from triguard.agent.trace import AgentTrace
from triguard.agent.parser import parse_xml_response, build_verdict_dict, extract_verdict_from_state
import re
from triguard.agent.prompts import get_prompts_for_language, AblationPrompts
from triguard.input.rule_extractor import RuleExtractor
from triguard.input.code_extractor import CodeContextExtractor
from triguard.config import DEFAULT_MODEL, init_config, AblationConfig


# ============================================================================
# API Key Loading
# ============================================================================

def load_api_keys(env_file: Optional[str] = None) -> Dict[str, str]:
    """Load API keys from .api_key.env file using python-dotenv"""
    if env_file is None:
        env_path = Path(__file__).resolve().parents[2] / ".api_key.env"
    else:
        env_path = Path(env_file)

    if env_path.exists():
        return dict(dotenv_values(env_path))
    return {}


def get_api_key(provider: str, env_file: Optional[str] = None) -> Optional[str]:
    """Get API key for specified provider"""
    keys = load_api_keys(env_file)
    key_mapping = {
        'openai': 'OPENAI_API_KEY',
        'anthropic': 'ANTHROPIC_API_KEY',
        'deepseek': 'DEEPSEEK_API_KEY',
        'dashscope': 'DASHSCOPE_API_KEY',
        'gemini': 'GEMINI_API_KEY',
        'google': 'GEMINI_API_KEY',
        'glm': 'GLM_API_KEY',
    }
    key_name = key_mapping.get(provider.lower())
    if not key_name:
        return None
    return keys.get(key_name) or os.environ.get(key_name)


class _ChatGLM(ChatOpenAI):
    """ChatOpenAI that copies GLM's reasoning_content into additional_kwargs."""

    def _create_chat_result(self, response, generation_info=None):
        result = super()._create_chat_result(response, generation_info)
        data = response if isinstance(response, dict) else response.model_dump()
        for gen, choice in zip(result.generations, data.get("choices", [])):
            reasoning = (choice.get("message") or {}).get("reasoning_content")
            if reasoning:
                gen.message.additional_kwargs["reasoning_content"] = reasoning
        return result


def _content_to_text(content) -> str:
    """Flatten an LLM message content to plain text.

    Thinking models (e.g. Gemini 3.x via the native SDK) return content as a list of
    parts (text + reasoning blocks) rather than a string; downstream XML parsing needs text.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, str):
                parts.append(p)
            elif isinstance(p, dict) and "text" in p:
                parts.append(p["text"])
        return "\n".join(parts)
    return str(content) if content is not None else ""


# ============================================================================
# LangGraph State Definition
# ============================================================================

class AgentState(TypedDict):
    """
    Agent state for LangGraph workflow.

    Following LangGraph best practices:
    - Use TypedDict for type safety
    - Use add_messages annotation for automatic message accumulation
    - Keep state minimal and focused
    """
    messages: Annotated[Sequence[BaseMessage], add_messages]
    alert: Dict[str, Any]
    verdict: Optional[Dict[str, Any]]
    tool_call_count: int


# Build-layout conventions for code that is normally not deployed. Module markers are only
# looked for in the directories ABOVE the source root: segments below it are Java package
# names (e.g. OWASP Benchmark's `org/owasp/benchmark/testcode/`, which is production code
# under src/main) and say nothing about deployment.
_TEST_ROOT_RE = re.compile(r'(^|/)src/(test|it|integration-?test|testFixtures)/', re.IGNORECASE)
_SOURCE_ROOT_RE = re.compile(r'(^|/)src/[^/]+/(java|kotlin|groovy|scala|resources|webapp)/', re.IGNORECASE)
_NONPROD_MODULE_RE = re.compile(
    r'(^|/)(testsuite|test-?apps?|tests?|integration-?tests?|it-tests?|samples?|examples?|demos?)/',
    re.IGNORECASE)
_PROD_ROOT_RE = re.compile(r'(^|/)src/main/', re.IGNORECASE)


def _last_survivor_count(messages) -> Optional[int]:
    """Surviving-payload count reported by the LAST test_sanitizer call of a phase (None if the
    phase executed no guard). Read from the tool's machine-readable marker, not from LLM text."""
    from triguard.agent.payload_exec import SURVIVOR_RE
    for msg in reversed(list(messages or [])):
        if getattr(msg, "type", None) == "tool" and getattr(msg, "name", None) == "test_sanitizer":
            m = SURVIVOR_RE.search(_content_to_text(getattr(msg, "content", "")))
            return int(m.group(1)) if m else None   # failed execution -> no constraint
    return None


def _apply_survivor_rule(phase_result: str, phase_tag: str, survivors: Optional[int]):
    """Deterministic survivor rule: if the last executed guard step of this phase still lets a
    payload through, the edge cannot be judged inconsistent -- the model cannot overrule it.
    Returns (phase_result, overridden). The override is appended as the edge's own final block,
    which `_extract_phase_consistency` reads as authoritative."""
    if not survivors or _extract_phase_consistency(phase_result or "", phase_tag) is not False:
        return phase_result, False
    note = (f"\n<{phase_tag}><consistent>true</consistent><reason>Deterministic survivor rule: the last "
            f"executed guard step (test_sanitizer) still let {survivors} payload(s) through, so this edge "
            f"cannot be judged inconsistent; the model's inconsistent conclusion is overridden."
            f"</reason></{phase_tag}>")
    return (phase_result or "") + note, True


def _location_context(file_path: str) -> str:
    """Deterministic deployment hint for the I-O check, from the file path only."""
    p = (file_path or "").replace("\\", "/")
    m = _TEST_ROOT_RE.search(p)
    if m:
        return f"TEST source root (`src/{m.group(2)}/`): test code, not part of the deployed product by build convention."
    root = _SOURCE_ROOT_RE.search(p)
    m = _NONPROD_MODULE_RE.search(p[:root.start() + 1] if root else p)
    if m:
        return (f"Located in a `{m.group(2)}/` directory: by convention a test/sample/example/demo module, "
                f"normally not deployed — keep only with evidence it ships in production.")
    if _PROD_ROOT_RE.search(p):
        return "Production source root (`src/main/`): deployed code (package/class names do not change this)."
    return "No test/sample marker in the path; treat as production code unless the build shows otherwise."


# ============================================================================
# TriGuard Agent
# ============================================================================

def _extract_phase_consistency(phase_result: str, phase_tag: str) -> Optional[bool]:
    """
    Extract consistency value from a phase result XML string.

    Args:
        phase_result: XML string containing phase result
        phase_tag: Tag name like 'mo_result', 'io_result', 'im_result'

    Returns:
        True if consistent, False if inconsistent, None if parse failed
    """
    # Strip markdown code fences (thinking models wrap output in ```). Only this phase's
    # edge counts: a phase may answer in the final-verdict format, which carries one
    # <im_analysis>/<mo_analysis>/<io_analysis> sub-block per edge, so values inside other
    # edges' sub-blocks are never read. Lookup order: the <phase_tag> block, then this
    # edge's <edge>_consistent tag, then this edge's <edge>_analysis sub-block, then the
    # <analysis_result> block (or the whole text) with other edges' sub-blocks removed.
    # Verbose/thinking models emit intermediate hypotheses before the final one, so the
    # LAST value in the chosen scope is the conclusion.
    flags = re.DOTALL | re.IGNORECASE
    text = re.sub(r'```+[a-zA-Z]*', '', phase_result)
    edge = phase_tag.split('_')[0].lower()
    cons_re = r'<consistent>\s*(true|false)\s*</consistent>'

    def last_value(scope: str, pattern: str = cons_re) -> Optional[bool]:
        matches = re.findall(pattern, scope, flags)
        return matches[-1].lower() == 'true' if matches else None

    for block in reversed(re.findall(rf'<{phase_tag}>(.*?)</{phase_tag}>', text, flags)):
        value = last_value(block)
        if value is not None:
            return value

    value = last_value(text, rf'<{edge}_consistent>\s*(true|false)\s*</{edge}_consistent>')
    if value is not None:
        return value

    for block in reversed(re.findall(rf'<{edge}_analysis>(.*?)</{edge}_analysis>', text, flags)):
        value = last_value(block)
        if value is not None:
            return value

    remainder = re.sub(r'<([a-z]+)_analysis>.*?</\1_analysis>', '', text, flags=flags)
    remainder = re.sub(r'<[a-z]+_consistent>.*?</[a-z]+_consistent>', '', remainder, flags=flags)
    blocks = re.findall(r'<analysis_result>(.*?)</analysis_result>', remainder, flags)
    if blocks:
        value = last_value(blocks[-1])
        if value is not None:
            return value
    return last_value(remainder)


class TriGuardAgent:
    """
    TriGuard Agent using LangGraph.

    Three-phase analysis workflow (ordered for early termination):
    1. M-O Check: Mechanism-Observation consistency (determines FP)
    2. I-O Check: Intent-Observation consistency (determines FP)
    3. I-M Check: Intent-Mechanism consistency (for classification only)

    Early termination:
    - M-O inconsistent → FP (Tool Abstraction Error), skip remaining checks
    - I-O inconsistent → FP (Scenario Mismatch), skip I-M check
    """

    def __init__(
        self,
        llm_provider: str = "openai",
        model: str = DEFAULT_MODEL,
        api_key: Optional[str] = None,
        project_root: str = "",
        config_path: Optional[str] = None,
        codeql_rules_path: Optional[str] = None,
        codeql_packages_dir: Optional[str] = None,
        blacklist_config: Optional[Dict] = None,
        whitelist_config: Optional[Dict] = None,
        verbose: bool = False,
        enable_logging: bool = False,
        language: Optional[str] = None,
        ablation_config: Optional[AblationConfig] = None,
        full_trace: bool = False,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        prompt_variant: Optional[str] = None
    ):
        """
        Initialize TriGuard Agent.

        Args:
            llm_provider: LLM provider ("openai", "anthropic", "gemini", "deepseek", "glm")
            model: Model name
            api_key: API key (loads from .api_key.env if not provided)
            project_root: Project root directory
            config_path: Path to YAML config file (optional)
            codeql_rules_path: Path to CodeQL rules JSON (overrides config)
            codeql_packages_dir: CodeQL packages directory (overrides config)
            blacklist_config: Custom blacklist (overrides config)
            whitelist_config: Custom whitelist (overrides config)
            verbose: Verbose logging
            enable_logging: Enable detailed trace logging
            language: Target language (java, cpp, c) for specialized prompts
            temperature: Sampling temperature; None leaves it to the provider default
            max_tokens: Output-token cap; None leaves it to the provider default
            prompt_variant: Tool-specific prompt set (e.g. "cppcheck"); its
                files take precedence over the language-specific ones
        """
        # Initialize config (YAML file + overrides)
        config = init_config(
            config_path=config_path,
            project_root=project_root,
            codeql_rules_path=codeql_rules_path,
            codeql_packages_dir=codeql_packages_dir
        )

        # Load language-specific prompts if language is specified
        self.language = language or getattr(getattr(config, 'code_extraction', None), 'language', None)
        self.prompt_variant = prompt_variant
        self.prompts = get_prompts_for_language(self.language, self.prompt_variant)

        self.verbose = verbose
        self.project_root = project_root or config.project.root
        self._last_phase_tool_calls: Optional[int] = None  # tool calls of the last tool-using phase
        self._last_phase_survivors: Optional[int] = None  # survivors of its last test_sanitizer call
        self.model = model
        self.provider = llm_provider
        self.enable_logging = enable_logging
        self.trace: Optional[AgentTrace] = None
        # Ablation config (parameter overrides any config-file ablation section)
        self.ablation = ablation_config if ablation_config is not None else AblationConfig()
        # Full trace: untruncated prompts, responses and tool outputs (opt-in).
        self.full_trace = full_trace

        if api_key is None:
            api_key = get_api_key(llm_provider)

        self.temperature = temperature
        self.max_tokens = max_tokens
        self.llm = self._create_llm(llm_provider, model, api_key)

        # Set tool context with config values
        set_tool_context(
            project_root=self.project_root,
            codeql_packages_dir=config.rules.codeql_packages_dir,
            blacklist_config=blacklist_config or config.security.blacklist,
            whitelist_config=whitelist_config or config.security.whitelist,
            language=self.language,
        )

        self.tools = get_all_tools()
        self.tools_by_name = {tool.name: tool for tool in self.tools}
        self.llm_with_tools = self.llm.bind_tools(self.tools)
        self.graph = self._build_graph()

    def _sampling_kwargs(self, max_tokens_key: str = "max_tokens") -> Dict[str, Any]:
        """Temperature / output cap for the LLM client, only when explicitly set.

        Unset (None) values are not sent, so each provider applies its own default.
        """
        kwargs: Dict[str, Any] = {}
        if self.temperature is not None:
            kwargs["temperature"] = self.temperature
        if self.max_tokens is not None:
            kwargs[max_tokens_key] = self.max_tokens
        return kwargs

    def _create_llm(self, provider: str, model: str, api_key: Optional[str]):
        """Create LLM instance based on provider"""
        if provider == "openai":
            return ChatOpenAI(
                model=model,
                api_key=api_key,
                **self._sampling_kwargs()
            )
        elif provider == "anthropic":
            return ChatAnthropic(
                model_name=model,
                api_key=api_key,
                **self._sampling_kwargs()
            )
        elif provider == "deepseek":
            return ChatOpenAI(
                model=model,
                api_key=api_key,
                base_url="https://api.deepseek.com/v1",
                **self._sampling_kwargs()
            )
        elif provider == "glm":
            # Z.ai GLM (OpenAI-compatible). GLM 5.x is a thinking model: keep its
            # reasoning_content, which ChatOpenAI otherwise discards, for the trace.
            return _ChatGLM(
                model=model,
                api_key=api_key,
                base_url=os.environ.get("GLM_BASE_URL", "https://api.z.ai/api/paas/v4"),
                # low | high | max; the API defaults to max when unset.
                reasoning_effort=os.environ.get("GLM_REASONING_EFFORT") or None,
                max_retries=6,
                timeout=600,
                **self._sampling_kwargs()
            )
        elif provider in ("gemini", "google"):
            # Native SDK: Gemini 3.x needs thought_signature round-tripped for multi-turn tools,
            # which the OpenAI-compat endpoint drops.
            from langchain_google_genai import ChatGoogleGenerativeAI
            return ChatGoogleGenerativeAI(
                model=model,
                google_api_key=api_key,
                **self._sampling_kwargs(max_tokens_key="max_output_tokens")
            )
        else:
            raise ValueError(f"Unknown LLM provider: {provider}")

    def _build_graph(self):
        """Build LangGraph with tool support and logging"""
        base_tool_node = ToolNode(self.tools)

        def tool_node_with_logging(state: AgentState) -> Dict:
            """Execute tools and log results"""
            last_message = state["messages"][-1]
            tool_calls = getattr(last_message, 'tool_calls', [])
            start_time = time.time()

            result = base_tool_node.invoke(state)

            duration_ms = int((time.time() - start_time) * 1000)

            if self.trace and self.trace.enabled and "messages" in result:
                for i, msg in enumerate(result["messages"]):
                    if hasattr(msg, 'content') and i < len(tool_calls):
                        tc = tool_calls[i]
                        self.trace.log_tool_execution(
                            tool_name=tc.get("name", "unknown"),
                            tool_input=tc.get("args", {}),
                            tool_output=str(msg.content),
                            duration_ms=duration_ms // max(len(tool_calls), 1)
                        )
            return result

        def call_model(state: AgentState) -> Dict:
            """Call LLM with current messages"""
            messages = list(state["messages"])

            if self.trace:
                self.trace.start_step()

            response = self.llm_with_tools.invoke(messages)

            if self.trace and self.trace.enabled:
                has_tool_calls = hasattr(response, 'tool_calls') and response.tool_calls
                step_type = "tool_selection" if has_tool_calls else "reasoning"
                self.trace.log_llm_call(messages, response, step_type)

            tool_call_count = state.get("tool_call_count", 0)
            tool_calls = getattr(response, 'tool_calls', None)
            if tool_calls:
                tool_call_count += len(tool_calls)

            return {
                "messages": [response],
                "tool_call_count": tool_call_count
            }

        def should_continue(state: AgentState) -> str:
            """Routing function"""
            messages = state["messages"]
            if not messages:
                return END

            last_message = messages[-1]
            tool_calls = getattr(last_message, 'tool_calls', None)

            if tool_calls:
                return "tools"

            if isinstance(last_message, AIMessage):
                return "extract"

            return END

        def extract_result(state: AgentState) -> Dict:
            """Extract final verdict from messages"""
            verdict_data = extract_verdict_from_state(state)
            if verdict_data:
                return {"verdict": verdict_data}
            return {"verdict": {"verdict": "UNKNOWN", "explanation": "Could not extract result"}}

        workflow = StateGraph(AgentState)
        workflow.add_node("agent", call_model)
        workflow.add_node("tools", tool_node_with_logging)
        workflow.add_node("extract", extract_result)
        workflow.set_entry_point("agent")
        workflow.add_conditional_edges(
            "agent",
            should_continue,
            {"tools": "tools", "extract": "extract", "agent": "agent", END: END}
        )
        workflow.add_edge("tools", "agent")
        workflow.add_edge("extract", END)

        return workflow.compile()

    def analyze(
        self,
        alert: AlertContext,
        max_iterations: int = 31,
        output_dir: Optional[str] = None,
        cached_im_context: Optional[str] = None,
        early_termination: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze alert using three-phase workflow with early termination.

        Execution order:
        1. M-O Check - if inconsistent → FP, terminate early
        2. I-O Check - if inconsistent → FP, terminate early
        3. I-M Check - for classification only (does not determine FP)

        Args:
            alert: Alert context to analyze
            max_iterations: Maximum tool iterations per phase
            output_dir: Output directory for trace logs
            cached_im_context: Cached I-M analysis context (XML format from IMCache)
            early_termination: If False, run all three phases even after an
                inconsistency is found (useful for co-firing diagnostics).

        Returns:
            Analysis result dict with verdict, explanation, phase results,
            and early_terminated flag if applicable.
        """
        return self._analyze_phased(alert, max_iterations, output_dir, cached_im_context, early_termination)

    def _analyze_phased(
        self,
        alert: AlertContext,
        max_iterations: int = 31,
        output_dir: Optional[str] = None,
        cached_im_context: Optional[str] = None,
        early_termination: bool = True
    ) -> Dict[str, Any]:
        """
        Three-phase analysis with early termination support.

        Execution order:
        1. M-O Check - if inconsistent → FP, skip remaining
        2. I-O Check - if inconsistent → FP, skip I-M
        3. I-M Check (classification only) - does not determine FP

        Early termination saves tokens when FP is detected early.
        When early_termination=False all three phases run regardless of results.
        """
        trace_dir = Path(output_dir) / "traces" if output_dir else None
        self.trace = AgentTrace(
            enabled=self.enable_logging,
            output_dir=str(trace_dir) if trace_dir else None,
            model=self.model,
            provider=self.provider,
            full_content=self.full_trace
        )

        alert_info = {
            "rule_id": alert.rule_id,
            "file_path": alert.file_path,
            "line_number": alert.line_number,
            "message": alert.message,
            "phased": True,
            "early_termination": early_termination,
            "im_cached": cached_im_context is not None
        }
        self.trace.start_run(alert.alert_id, alert_info)

        # Extract context upfront
        code_extractor = CodeContextExtractor(context_lines=30, language=self.language or "java")
        observation = code_extractor.extract_observation(alert, self.project_root)
        code_context = observation.to_prompt_context()

        # Pick the KB: the configured `rules_knowledge_base` if set,
        # otherwise the CodeQL Java rules path.
        from triguard.config import get_config as _get_cfg
        _cfg = _get_cfg()
        _kb_path = (_cfg.sast_tool.rules_knowledge_base
                    if getattr(_cfg, "sast_tool", None) and _cfg.sast_tool.rules_knowledge_base
                    else None)
        rule_extractor = RuleExtractor(rules_path=_kb_path)
        intent = rule_extractor.extract_intent(alert.rule_id)
        mechanism = rule_extractor.extract_mechanism(alert.rule_id)

        format_args = {
            "rule_id": alert.rule_id,
            "file_path": alert.file_path,
            "line_number": alert.line_number,
            "message": alert.message,
            "intent": intent.to_prompt_context(),
            "mechanism": mechanism.to_prompt_context(),
            "code_context": code_context,
            "location_context": _location_context(alert.file_path),
        }

        # For returning I-M data to cache
        im_cache_data = None

        # Initialize phase results
        mo_result = None
        io_result = None
        im_result = None
        early_terminated = False
        early_termination_phase = None
        survivor_overrides: List[str] = []  # edges forced consistent by the survivor rule

        # ----- Ablation wiring -----
        # no_mo_check / no_io_check skip one phase; the remaining phases use the standard prompts.
        abl = self.ablation
        mode = abl.mode if abl.enabled else None
        leave_one_out = mode in ("no_mo_check", "no_io_check")
        ab_system = self.prompts['system'] if leave_one_out else (
            AblationPrompts.get_system_prompt(mode) if mode else None)

        mo_active = not abl.skip_mo_check
        io_active = not abl.skip_io_check
        im_active = not abl.skip_im_check

        mo_template = self.prompts['mo_check']
        io_template = self.prompts['io_check']
        im_template = self.prompts['im_check']
        if mode == "no_rule_semantics":
            mo_template = AblationPrompts.MO_CHECK_NO_SEMANTICS
            io_template = AblationPrompts.IO_CHECK_NO_SEMANTICS
        elif mode == "im_only":
            im_template = AblationPrompts.IM_CHECK_DECIDES_VERDICT
        elif mode == "mo_only":
            mo_template = AblationPrompts.MO_CHECK_DECIDES_VERDICT

        if abl.enabled and not abl.include_intent:
            format_args["intent"] = ""
        if abl.enabled and not abl.include_mechanism:
            format_args["mechanism"] = ""

        try:
            # ---- Phase 1: M-O ----
            if mo_active:
                if self.verbose:
                    print(f"  [Phase 1] M-O Check...")
                mo_prompt = mo_template.format(**format_args)
                # mo_only decides alone: run tool-free to isolate the M-O edge (matches im_only).
                mo_use_tools = mode != "mo_only"
                mo_result = self._run_phase(mo_prompt, use_tools=mo_use_tools, max_iterations=max_iterations, system_prompt=ab_system)
                if mo_use_tools and not mode:
                    mo_result, hit = _apply_survivor_rule(mo_result, 'mo_result', self._last_phase_survivors)
                    if hit:
                        survivor_overrides.append("M-O")
                mo_consistent = _extract_phase_consistency(mo_result, 'mo_result')
                if mo_consistent is False and early_termination:
                    early_terminated = True
                    early_termination_phase = "M-O"
                    io_result = "<io_result><consistent>skipped</consistent><reason>Early termination: M-O already inconsistent</reason></io_result>"
                    im_result = "<im_result><consistent>skipped</consistent><reason>Early termination: M-O already inconsistent</reason></im_result>"
            else:
                mo_result = "<mo_result><consistent>skipped</consistent><reason>Ablation: M-O edge removed</reason></mo_result>"

            # ---- Phase 2: I-O ----
            if io_active and not early_terminated:
                if self.verbose:
                    print(f"  [Phase 2] I-O Check...")
                io_prompt = io_template.format(**format_args)
                io_result = self._run_phase(io_prompt, use_tools=True, max_iterations=max_iterations, system_prompt=ab_system)
                io_consistent = _extract_phase_consistency(io_result, 'io_result')
                # A "vulnerability present" conclusion reached without a single tool call has not
                # verified deployment, source provenance or harm (Principles 5-7): ask once to
                # investigate before it can retain the warning. Full mode only (ablations untouched).
                if io_consistent is True and not mode and self._last_phase_tool_calls == 0:
                    if self.verbose:
                        print(f"  [Phase 2] I-O concluded without tools; re-checking once...")
                    io_result = self._run_phase(
                        "[You previously concluded consistent=true WITHOUT using any tool. Before concluding "
                        "the vulnerability is present, use tools to verify: (1) the file is deployed "
                        "(Principle 5), (2) the concrete entry point and who controls the value "
                        "(Principle 6), (3) the concrete harm at the sink (Principle 7).]\n\n" + io_prompt,
                        use_tools=True, max_iterations=max_iterations, system_prompt=ab_system)
                    io_consistent = _extract_phase_consistency(io_result, 'io_result')
                if not mode:
                    io_result, hit = _apply_survivor_rule(io_result, 'io_result', self._last_phase_survivors)
                    if hit:
                        survivor_overrides.append("I-O")
                        io_consistent = _extract_phase_consistency(io_result, 'io_result')
                if io_consistent is False and early_termination:
                    early_terminated = True
                    early_termination_phase = "I-O"
                    im_result = "<im_result><consistent>skipped</consistent><reason>Early termination: I-O already inconsistent</reason></im_result>"
            elif not io_active:
                io_result = "<io_result><consistent>skipped</consistent><reason>Ablation: I-O edge removed</reason></io_result>"

            # ---- Phase 3: I-M (classification; or verdict in im_only) ----
            if im_active and not early_terminated:
                if cached_im_context and not abl.im_determines_verdict:
                    if self.verbose:
                        print(f"  [Phase 3] I-M Check (CACHED)")
                    im_result = cached_im_context
                else:
                    if self.verbose:
                        print(f"  [Phase 3] I-M Check...")
                    im_prompt = im_template.format(**format_args)
                    im_result = self._run_phase(im_prompt, use_tools=False, system_prompt=ab_system)
                    if not abl.im_determines_verdict:
                        im_cache_data = {
                            "intent": {
                                "rule_id": alert.rule_id,
                                "description": intent.description,
                                "vulnerability_type": intent.vulnerability_type,
                                "cwe_ids": intent.cwe_ids
                            },
                            "mechanism": {
                                "rule_id": alert.rule_id,
                                "analysis_type": mechanism.analysis_type,
                                "source_predicate": mechanism.source_predicate,
                                "sink_predicate": mechanism.sink_predicate,
                                "barrier_predicate": mechanism.barrier_predicate
                            }
                        }
            elif not im_active and not early_terminated:
                im_result = "<im_result><consistent>skipped</consistent><reason>Ablation: I-M edge removed</reason></im_result>"

            # ---- Final verdict ----
            if self.verbose:
                print(f"  [Final] Verdict...")
            if leave_one_out or not mode:
                final_template = self.prompts['final_verdict']
            else:
                final_template = AblationPrompts.get_final_verdict_prompt(mode)
            final_prompt = final_template.format(
                rule_id=alert.rule_id,
                file_path=alert.file_path,
                line_number=alert.line_number,
                im_result=im_result,
                mo_result=mo_result,
                io_result=io_result
            )
            final_result = self._run_phase(final_prompt, use_tools=False, system_prompt=ab_system)

            # Programmatic verdict from the ACTIVE verdict edges (robust to skipped edges)
            verdict = "UNKNOWN"
            failure_type = None
            failure_reason = ""
            # Rule-level I-M signal: computed for the rule-defect set G, but EXCLUDED
            # from the verdict edges in full mode (I-M never gates the verdict).
            im_consistent = None

            if abl.im_determines_verdict:
                im_consistent = _extract_phase_consistency(im_result, 'im_result')
                mo_consistent = io_consistent = None
                if im_consistent is False:
                    verdict, failure_type = "FP", "I-M"
                    failure_reason = "Rule mechanism over-approximates its intent"
                elif im_consistent is True:
                    verdict = "TP"
            else:
                mo_consistent = _extract_phase_consistency(mo_result, 'mo_result') if mo_active else None
                io_consistent = _extract_phase_consistency(io_result, 'io_result') if io_active else None
                im_consistent = _extract_phase_consistency(im_result, 'im_result') if im_active else None
                edges = []
                if mo_active:
                    edges.append(("M-O", mo_consistent, "Mechanism's assumptions do not hold in the actual code"))
                if io_active:
                    edges.append(("I-O", io_consistent, "Vulnerability intent does not apply to this code context"))
                false_edge = next((e for e in edges if e[1] is False), None)
                if false_edge:
                    verdict, failure_type, failure_reason = "FP", false_edge[0], false_edge[2]
                elif edges and all(e[1] is True for e in edges):
                    verdict = "TP"

            # Parse final result for details; use as fallback when phases are inconclusive
            parsed = parse_xml_response(final_result)
            if parsed:
                verdict_dict = build_verdict_dict(parsed)
                if verdict == "UNKNOWN":
                    llm_verdict = parsed.get("verdict", "UNKNOWN")
                    if llm_verdict in ("TP", "FP"):
                        verdict = llm_verdict
                        failure_type = parsed.get("failure_type")
                        failure_reason = parsed.get("failure_reason", "")
                explanation = parsed.get("explanation", "")
            else:
                verdict_dict = {}
                explanation = f"Verdict from phase consistency (mode={mode}, M-O={mo_consistent}, I-O={io_consistent})"

            # No edge gave a conclusion (e.g. the tool-call budget was exhausted):
            # retain the warning rather than risk a missed vulnerability.
            if verdict == "UNKNOWN" and (mo_active or io_active or im_active):
                verdict = "TP"
                failure_type = None
                failure_reason = ""
                if not explanation:
                    explanation = "Step budget exhausted before conclusion; conservatively retained as TP."

            self.trace.end_run(
                verdict=verdict,
                success=(verdict != "UNKNOWN"),
                failure_type=failure_type,
                failure_reason=failure_reason,
                explanation=explanation
            )
            trace_file = self.trace.save()

            # Add I-M consistency to cache data if we have fresh analysis
            if im_cache_data and parsed:
                im_analysis = parsed.get("im_analysis", {})
                im_cache_data["im_consistent"] = im_analysis.get("consistent", True)
                im_cache_data["im_issues"] = im_analysis.get("issues", [])
                im_cache_data["im_evidence"] = im_analysis.get("evidence", [])

            trace_summary = self.trace.get_summary()
            result = {
                "alert_id": alert.alert_id,
                "verdict": verdict,
                "explanation": explanation,
                "im_consistent": im_consistent,
                "im_result": verdict_dict.get("im_result", {}),
                "mo_result": verdict_dict.get("mo_result", {}),
                "io_result": verdict_dict.get("io_result", {}),
                "failure_type": failure_type,
                "failure_reason": failure_reason,
                "tool_call_count": trace_summary.get("tool_calls", 0),
                "early_terminated": early_terminated,
                "early_termination_phase": early_termination_phase,
                "survivor_overrides": survivor_overrides,
                "phase_outputs": {
                    "mo": mo_result,
                    "io": io_result,
                    "im": im_result
                },
                "trace_file": trace_file,
                "trace_summary": trace_summary
            }

            # Include I-M cache data if available (fresh analysis, not from cache)
            if im_cache_data:
                result["im_cache_data"] = im_cache_data

            return result

        except Exception as e:
            self.trace.log_error(str(e), error_type=type(e).__name__)
            self.trace.end_run(
                verdict="UNKNOWN",
                success=False,
                explanation=f"Error: {str(e)}"
            )
            trace_file = self.trace.save()

            if self.verbose:
                import traceback
                traceback.print_exc()

            return {
                "alert_id": alert.alert_id,
                "verdict": "UNKNOWN",
                "explanation": f"Analysis failed: {str(e)}",
                "error": str(e),
                "trace_file": trace_file
            }

    def _run_phase(
        self,
        prompt: str,
        use_tools: bool = False,
        max_iterations: int = 31,
        system_prompt: Optional[str] = None
    ) -> str:
        """Run a single analysis phase."""
        messages = [
            SystemMessage(content=system_prompt or self.prompts['system']),
            HumanMessage(content=prompt)
        ]

        if use_tools:
            initial_state: AgentState = {
                "messages": messages,
                "alert": {},
                "verdict": None,
                "tool_call_count": 0
            }
            # Each tool call takes two graph steps: max_iterations = 31 allows 50 tool calls.
            config = {"recursion_limit": max_iterations * 3 + 10}

            if self.trace:
                self.trace.start_step()

            self._last_phase_tool_calls = None
            self._last_phase_survivors = None
            try:
                final_state = self.graph.invoke(initial_state, config)
            except GraphRecursionError:
                # Tool-call budget exhausted: return no result, so _analyze_phased
                # retains the warning unless another edge fails.
                return ""
            self._last_phase_tool_calls = final_state.get("tool_call_count", 0)
            self._last_phase_survivors = _last_survivor_count(final_state.get("messages", []))

            for msg in reversed(final_state.get("messages", [])):
                if isinstance(msg, AIMessage) and msg.content:
                    return _content_to_text(msg.content)
            return ""
        else:
            if self.trace:
                self.trace.start_step()

            response = self.llm.invoke(messages)

            if self.trace and self.trace.enabled:
                self.trace.log_llm_call(messages, response, "phase_check")

            return _content_to_text(getattr(response, 'content', ""))

    def analyze_batch(
        self,
        alerts: List[AlertContext],
        max_iterations: int = 31,
        output_dir: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Batch analyze multiple alerts"""
        results = []
        for i, alert in enumerate(alerts):
            if self.verbose:
                print(f"\n[{i+1}/{len(alerts)}] {alert.alert_id}")
            result = self.analyze(alert, max_iterations, output_dir)
            results.append(result)
        return results


# ============================================================================
# Convenience Functions
# ============================================================================

def create_agent(
    project_root: str,
    llm_provider: str = "openai",
    model: str = DEFAULT_MODEL,
    api_key: Optional[str] = None,
    config_path: Optional[str] = None,
    codeql_rules_path: Optional[str] = None,
    verbose: bool = False,
    enable_logging: bool = False
) -> TriGuardAgent:
    """Create TriGuard Agent"""
    return TriGuardAgent(
        llm_provider=llm_provider,
        model=model,
        api_key=api_key,
        project_root=project_root,
        config_path=config_path,
        codeql_rules_path=codeql_rules_path,
        verbose=verbose,
        enable_logging=enable_logging
    )


def analyze_alert(
    alert_dict: Dict[str, Any],
    project_root: str,
    llm_provider: str = "openai",
    model: str = DEFAULT_MODEL,
    api_key: Optional[str] = None,
    verbose: bool = False
) -> Dict[str, Any]:
    """Analyze single alert from dictionary"""
    alert = AlertContext(
        alert_id=alert_dict.get("alert_id", "unknown"),
        rule_id=alert_dict.get("rule_id", "unknown"),
        file_path=alert_dict.get("file_path", ""),
        line_number=alert_dict.get("line_number", 0),
        message=alert_dict.get("message", ""),
        severity=alert_dict.get("severity", "warning"),
        rule_metadata=alert_dict.get("rule_metadata")
    )

    agent = create_agent(
        project_root=project_root,
        llm_provider=llm_provider,
        model=model,
        api_key=api_key,
        verbose=verbose
    )

    return agent.analyze(alert)
