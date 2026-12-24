"""
TriGuard Agent Prompts

Centralized prompt loading for the agent workflow.
Supports language-specific prompts (Java, C/C++)
"""
from pathlib import Path
from typing import Optional

PROMPTS_DIR = Path(__file__).parent

# Supported languages with specialized prompts. 'cpp' covers C/C++ (Infer
# memory-safety reasoning); 'c' is normalized to the cpp prompt set below.
SUPPORTED_LANGUAGES = {'java', 'cpp', 'c'}

# Languages that share another language's prompt files (no separate set needed).
_PROMPT_LANGUAGE_ALIAS = {'c': 'cpp'}


def load_prompt(name: str, language: Optional[str] = None,
                variant: Optional[str] = None) -> str:
    """
    Load a prompt template by name, optionally tool- or language-specific.

    Lookup order: `{name}_{variant}.txt`, `{name}_{lang}.txt`, `{name}.txt`.

    Args:
        name: Prompt name (without .txt extension)
        language: Target language (java, cpp/c). If provided and a
                 language-specific prompt exists, it will be used.
        variant: Tool-specific prompt variant (e.g. "cppcheck"). If provided
                 and `{name}_{variant}.txt` exists, it takes precedence over
                 the language-specific prompt.

    Returns:
        Prompt content as string

    Raises:
        FileNotFoundError: If prompt file does not exist
    """
    if variant:
        variant_path = PROMPTS_DIR / f"{name}_{variant.lower()}.txt"
        if variant_path.exists():
            return variant_path.read_text(encoding='utf-8')

    if language and language.lower() in SUPPORTED_LANGUAGES:
        lang = language.lower()
        lang = _PROMPT_LANGUAGE_ALIAS.get(lang, lang)  # c -> cpp
        lang_path = PROMPTS_DIR / f"{name}_{lang}.txt"
        if lang_path.exists():
            return lang_path.read_text(encoding='utf-8')

    path = PROMPTS_DIR / f"{name}.txt"
    if not path.exists():
        raise FileNotFoundError(f"Prompt not found: {path}")
    return path.read_text(encoding='utf-8')


def get_prompts_for_language(language: Optional[str] = None,
                             variant: Optional[str] = None) -> dict:
    """
    Get all prompts for a specific language and optional tool variant.

    Args:
        language: Target language (java, cpp/c). If None, returns default prompts.
        variant: Tool-specific prompt variant (e.g. "cppcheck"); see load_prompt.

    Returns:
        Dictionary with prompt names as keys and prompt content as values.
    """
    return {
        name: load_prompt(name, language, variant)
        for name in ('system', 'im_check', 'mo_check', 'io_check', 'final_verdict')
    }


# Pre-load commonly used prompts (default/Java)
SYSTEM_PROMPT = load_prompt("system")
IM_CHECK_PROMPT = load_prompt("im_check")
MO_CHECK_PROMPT = load_prompt("mo_check")
IO_CHECK_PROMPT = load_prompt("io_check")
FINAL_VERDICT_PROMPT = load_prompt("final_verdict")


# ============================================================================
# Ablation Mode Prompts
# ============================================================================

ABLATION_DIR = PROMPTS_DIR / "ablation"


def load_ablation_prompt(name: str) -> str:
    """Load a prompt template from the ablation/ subdirectory."""
    path = ABLATION_DIR / f"{name}.txt"
    if not path.exists():
        raise FileNotFoundError(f"Ablation prompt not found: {path}")
    return path.read_text(encoding='utf-8')


class AblationPrompts:
    """Prompts for ablation variants; no_mo_check and no_io_check use the standard prompts."""

    # Mode-specific system prompts
    SYSTEM_NO_SEMANTICS = load_ablation_prompt("system_no_semantics")
    SYSTEM_NO_IM = load_ablation_prompt("system_no_im")
    SYSTEM_IM_ONLY = load_ablation_prompt("system_im_only")
    SYSTEM_MO_ONLY = load_ablation_prompt("system_mo_only")

    # no_rule_semantics check prompts
    MO_CHECK_NO_SEMANTICS = load_ablation_prompt("mo_check_no_semantics")
    IO_CHECK_NO_SEMANTICS = load_ablation_prompt("io_check_no_semantics")

    # I-M check that determines the verdict (im_only)
    IM_CHECK_DECIDES_VERDICT = load_ablation_prompt("im_check_decides_verdict")

    # M-O check that determines the verdict (mo_only)
    MO_CHECK_DECIDES_VERDICT = load_ablation_prompt("mo_check_decides_verdict")

    # Mode-specific final-verdict prompts
    FINAL_VERDICT_NO_SEMANTICS = load_ablation_prompt("final_verdict_no_semantics")
    FINAL_VERDICT_NO_IM = load_ablation_prompt("final_verdict_no_im")
    FINAL_VERDICT_IM_ONLY = load_ablation_prompt("final_verdict_im_only")
    FINAL_VERDICT_MO_ONLY = load_ablation_prompt("final_verdict_mo_only")

    _SYSTEM = {
        "no_rule_semantics": SYSTEM_NO_SEMANTICS,
        "no_im_check": SYSTEM_NO_IM,
        "im_only": SYSTEM_IM_ONLY,
        "mo_only": SYSTEM_MO_ONLY,
    }
    _FINAL = {
        "no_rule_semantics": FINAL_VERDICT_NO_SEMANTICS,
        "no_im_check": FINAL_VERDICT_NO_IM,
        "im_only": FINAL_VERDICT_IM_ONLY,
        "mo_only": FINAL_VERDICT_MO_ONLY,
    }

    @classmethod
    def get_system_prompt(cls, mode):
        """System prompt for an ablation mode (falls back to the full-pipeline system)."""
        return cls._SYSTEM.get(mode, SYSTEM_PROMPT)

    @classmethod
    def get_final_verdict_prompt(cls, mode):
        """Final-verdict prompt for an ablation mode (falls back to the full one)."""
        return cls._FINAL.get(mode, FINAL_VERDICT_PROMPT)
