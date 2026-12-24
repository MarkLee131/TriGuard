"""
TriGuard Configuration Management

Supports YAML config file with full schema including evaluation settings.
"""
import os
from pathlib import Path
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field

import yaml


# ============================================================================
# Default Paths
# ============================================================================

def _get_default_rules_path() -> str:
    """Default: tools-data/codeql/codeql-java-rules-full.json"""
    return str(Path(__file__).resolve().parents[1] / "tools-data" / "codeql" / "codeql-java-rules-full.json")


def _get_default_codeql_packages_dir() -> str:
    """Default: ~/.codeql/packages"""
    return str(Path.home() / ".codeql" / "packages")


# ============================================================================
# Configuration Data Classes
# ============================================================================

@dataclass
class ProjectConfig:
    """Project-related configuration"""
    root: str = ""


@dataclass
class RulesConfig:
    """Rules and CodeQL configuration"""
    codeql_rules_path: str = ""
    codeql_packages_dir: str = ""

    def __post_init__(self):
        if not self.codeql_rules_path:
            self.codeql_rules_path = _get_default_rules_path()
        if not self.codeql_packages_dir:
            self.codeql_packages_dir = _get_default_codeql_packages_dir()


@dataclass
class SecurityListsConfig:
    """Security blacklist/whitelist configuration"""
    blacklist: Dict[str, List[str]] = field(default_factory=lambda: {
        'source': ['getParameter', 'getHeader', 'getCookie', 'getInputStream', 'getReader'],
        'sink': ['executeQuery', 'executeUpdate', 'execute', 'Runtime.exec', 'ProcessBuilder'],
        'dangerous_api': ['Runtime.getRuntime().exec', 'ScriptEngine.eval', 'ObjectInputStream.readObject']
    })
    whitelist: Dict[str, List[str]] = field(default_factory=lambda: {
        'sanitizer': ['escapeHtml', 'escapeXml', 'escapeSql', 'PreparedStatement.setString'],
        'safe_source': ['getSession().getAttribute', 'request.getUserPrincipal'],
        'framework_protection': ['@Query', 'CriteriaBuilder', 'JdbcTemplate']
    })


# ============================================================================
# Evaluation Configuration
# ============================================================================

@dataclass
class SASTToolConfig:
    """SAST tool configuration"""
    name: str = "codeql"
    version: str = ""
    result_file: str = ""
    result_format: str = "sarif"
    rules_knowledge_base: str = ""
    tool_specific: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GroundTruthConfig:
    """Ground truth configuration"""
    file: str = ""
    format: str = "csv"
    csv_columns: Dict[str, int] = field(default_factory=lambda: {
        'test_name': 0,
        'category': 1,
        'is_real_vuln': 2,
        'cwe': 3
    })


@dataclass
class AnalysisConfig:
    """Analysis configuration"""
    max_iterations: int = 31
    verbose: bool = False


@dataclass
class SamplingConfig:
    """Sampling configuration"""
    size: Optional[int] = None
    seed: int = 42
    strategy: str = "random"  # random, balanced
    vuln_type: Optional[str] = None
    fps_only: bool = False
    tps_only: bool = False


@dataclass
class OutputConfig:
    """Output configuration"""
    dir: str = "results"
    trace: bool = True
    # Untruncated prompts, responses and tool outputs in traces
    full_trace: bool = False
    formats: List[str] = field(default_factory=lambda: ["json", "csv", "txt"])



@dataclass
class AblationConfig:
    """Ablation experiment configuration.

    Leave-one-out modes: exactly one edge is removed and the surviving edges run
    unchanged from Full; everything else is held fixed.
      no_mo_check  - remove M-O; I-O decides
      no_io_check  - remove I-O; M-O decides
      no_im_check  - remove I-M; M-O+I-O decide (I-M never gated the verdict)
    Also supported: no_rule_semantics (drop I/M context), im_only (I-M decides),
    mo_only (M-O decides).
    """
    enabled: bool = False
    mode: str = ""
    include_intent: bool = True
    include_mechanism: bool = True
    skip_im_check: bool = False
    skip_mo_check: bool = False
    skip_io_check: bool = False
    im_determines_verdict: bool = False

    def __post_init__(self):
        if self.mode == "no_rule_semantics":
            self.enabled = True
            self.include_intent = False
            self.include_mechanism = False
            self.skip_im_check = True
        elif self.mode == "no_im_check":
            self.enabled = True
            self.skip_im_check = True
        elif self.mode == "no_mo_check":
            self.enabled = True
            self.skip_mo_check = True
        elif self.mode == "no_io_check":
            self.enabled = True
            self.skip_io_check = True
        elif self.mode == "im_only":
            self.enabled = True
            self.skip_mo_check = True
            self.skip_io_check = True
            self.im_determines_verdict = True
        elif self.mode == "mo_only":
            self.enabled = True
            self.skip_io_check = True
            self.skip_im_check = True


# Default model of the code. The paper's TriGuard runs used gpt-5-mini, which OpenAI has retired.
DEFAULT_MODEL = "gpt-5.4-mini"


@dataclass
class LLMConfig:
    """LLM configuration"""
    provider: str = "openai"
    model: str = DEFAULT_MODEL
    api_key_env: str = "OPENAI_API_KEY"
    # None = not sent; the provider applies its own default.
    temperature: Optional[float] = None
    max_tokens: Optional[int] = None


# ============================================================================
# Main Configuration Class
# ============================================================================

@dataclass
class TriGuardConfig:
    """Main TriGuard configuration"""
    profile: str = ""

    # Core configuration
    project: ProjectConfig = field(default_factory=ProjectConfig)
    rules: RulesConfig = field(default_factory=RulesConfig)
    security: SecurityListsConfig = field(default_factory=SecurityListsConfig)

    # Evaluation configuration
    sast_tool: SASTToolConfig = field(default_factory=SASTToolConfig)
    ground_truth: GroundTruthConfig = field(default_factory=GroundTruthConfig)
    analysis: AnalysisConfig = field(default_factory=AnalysisConfig)
    sampling: SamplingConfig = field(default_factory=SamplingConfig)
    output: OutputConfig = field(default_factory=OutputConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    ablation: AblationConfig = field(default_factory=AblationConfig)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TriGuardConfig":
        """Create config from dictionary"""
        project_data = data.get('project', {})
        rules_data = data.get('rules', {})
        security_data = data.get('security', {})
        sast_tool_data = data.get('sast_tool', {})
        ground_truth_data = data.get('ground_truth', {})
        analysis_data = data.get('analysis', {})
        sampling_data = data.get('sampling', {})
        output_data = data.get('output', {})
        llm_data = data.get('llm', {})
        ablation_data = data.get('ablation', {})

        return cls(
            profile=data.get('profile', ''),
            project=ProjectConfig(
                root=project_data.get('root', '')
            ),
            rules=RulesConfig(
                codeql_rules_path=rules_data.get('codeql_rules_path', ''),
                codeql_packages_dir=rules_data.get('codeql_packages_dir', '')
            ),
            security=SecurityListsConfig(
                blacklist=security_data.get('blacklist', SecurityListsConfig().blacklist),
                whitelist=security_data.get('whitelist', SecurityListsConfig().whitelist)
            ),
            sast_tool=SASTToolConfig(
                name=sast_tool_data.get('name', 'codeql'),
                version=sast_tool_data.get('version', ''),
                result_file=sast_tool_data.get('result_file', ''),
                result_format=sast_tool_data.get('result_format', 'sarif'),
                rules_knowledge_base=sast_tool_data.get('rules_knowledge_base', ''),
                tool_specific=sast_tool_data.get('tool_specific', {})
            ),
            ground_truth=GroundTruthConfig(
                file=ground_truth_data.get('file', ''),
                format=ground_truth_data.get('format', 'csv'),
                csv_columns=ground_truth_data.get('csv_columns', GroundTruthConfig().csv_columns)
            ),
            analysis=AnalysisConfig(
                max_iterations=analysis_data.get('max_iterations', 31),
                verbose=analysis_data.get('verbose', False)
            ),
            sampling=SamplingConfig(
                size=sampling_data.get('size'),
                seed=sampling_data.get('seed', 42),
                strategy=sampling_data.get('strategy', 'random'),
                vuln_type=sampling_data.get('vuln_type'),
                fps_only=sampling_data.get('fps_only', False),
                tps_only=sampling_data.get('tps_only', False)
            ),
            output=OutputConfig(
                dir=output_data.get('dir', 'results'),
                trace=output_data.get('trace', True),
                full_trace=output_data.get('full_trace', False),
                formats=output_data.get('formats', ['json', 'csv', 'txt'])
            ),
            llm=LLMConfig(
                provider=llm_data.get('provider', 'openai'),
                model=llm_data.get('model', DEFAULT_MODEL),
                api_key_env=llm_data.get('api_key_env', 'OPENAI_API_KEY'),
                temperature=llm_data.get('temperature'),
                max_tokens=llm_data.get('max_tokens')
            ),
            ablation=AblationConfig(
                enabled=ablation_data.get('enabled', False),
                mode=ablation_data.get('mode', ''),
                include_intent=ablation_data.get('include_intent', True),
                include_mechanism=ablation_data.get('include_mechanism', True),
                skip_im_check=ablation_data.get('skip_im_check', False),
                skip_mo_check=ablation_data.get('skip_mo_check', False),
                skip_io_check=ablation_data.get('skip_io_check', False),
                im_determines_verdict=ablation_data.get('im_determines_verdict', False)
            )
        )

    def to_dict(self) -> Dict[str, Any]:
        """Convert config to dictionary"""
        return {
            'profile': self.profile,
            'project': {
                'root': self.project.root
            },
            'rules': {
                'codeql_rules_path': self.rules.codeql_rules_path,
                'codeql_packages_dir': self.rules.codeql_packages_dir
            },
            'security': {
                'blacklist': self.security.blacklist,
                'whitelist': self.security.whitelist
            },
            'sast_tool': {
                'name': self.sast_tool.name,
                'version': self.sast_tool.version,
                'result_file': self.sast_tool.result_file,
                'result_format': self.sast_tool.result_format,
                'rules_knowledge_base': self.sast_tool.rules_knowledge_base,
                'tool_specific': self.sast_tool.tool_specific
            },
            'ground_truth': {
                'file': self.ground_truth.file,
                'format': self.ground_truth.format,
                'csv_columns': self.ground_truth.csv_columns
            },
            'analysis': {
                'max_iterations': self.analysis.max_iterations,
                'verbose': self.analysis.verbose
            },
            'sampling': {
                'size': self.sampling.size,
                'seed': self.sampling.seed,
                'strategy': self.sampling.strategy,
                'vuln_type': self.sampling.vuln_type,
                'fps_only': self.sampling.fps_only,
                'tps_only': self.sampling.tps_only
            },
            'output': {
                'dir': self.output.dir,
                'trace': self.output.trace,
                'full_trace': self.output.full_trace,
                'formats': self.output.formats
            },
            'llm': {
                'provider': self.llm.provider,
                'model': self.llm.model,
                'api_key_env': self.llm.api_key_env,
                'temperature': self.llm.temperature,
                'max_tokens': self.llm.max_tokens
            },
            'ablation': {
                'enabled': self.ablation.enabled,
                'mode': self.ablation.mode,
                'include_intent': self.ablation.include_intent,
                'include_mechanism': self.ablation.include_mechanism,
                'skip_im_check': self.ablation.skip_im_check,
                'skip_mo_check': self.ablation.skip_mo_check,
                'skip_io_check': self.ablation.skip_io_check,
                'im_determines_verdict': self.ablation.im_determines_verdict
            }
        }


# ============================================================================
# Configuration Loading
# ============================================================================

def load_config(config_path: Optional[str] = None, base_dir: Optional[str] = None) -> TriGuardConfig:
    """
    Load configuration from YAML file.

    Args:
        config_path: Path to YAML config file. If None, uses default config.
        base_dir: Base directory for resolving relative paths. If None, uses
                  the config file's parent directory.

    Returns:
        TriGuardConfig object
    """
    if config_path is None:
        return TriGuardConfig()

    path = Path(config_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    # Use config file's parent directory as base if not specified
    if base_dir is None:
        base_dir = str(path.parent)

    with open(path, 'r', encoding='utf-8') as f:
        data = yaml.safe_load(f) or {}

    config = TriGuardConfig.from_dict(data)

    # Expand and resolve paths
    config.rules.codeql_rules_path = _resolve_config_path(config.rules.codeql_rules_path, base_dir)
    config.rules.codeql_packages_dir = _resolve_config_path(config.rules.codeql_packages_dir, base_dir)
    config.project.root = _resolve_config_path(config.project.root, base_dir)
    config.sast_tool.result_file = _resolve_config_path(config.sast_tool.result_file, base_dir)
    config.sast_tool.rules_knowledge_base = _resolve_config_path(config.sast_tool.rules_knowledge_base, base_dir)
    config.ground_truth.file = _resolve_config_path(config.ground_truth.file, base_dir)
    config.output.dir = _resolve_config_path(config.output.dir, base_dir)

    return config


def _resolve_config_path(path: str, base_dir: str) -> str:
    """Resolve a config path: expand variables and resolve relative paths."""
    if not path:
        return path

    # Expand ~ and environment variables
    expanded = os.path.expanduser(os.path.expandvars(path))

    # If path is already absolute, return normalized path
    if os.path.isabs(expanded):
        return os.path.normpath(expanded)

    # Resolve relative path against base directory and normalize
    return os.path.normpath(str(Path(base_dir) / expanded))


def _expand_path(path: str) -> str:
    """Expand ~ and environment variables in path"""
    if not path:
        return path
    return os.path.expanduser(os.path.expandvars(path))


def resolve_path(path: str, base_dir: Optional[str] = None) -> Path:
    """
    Resolve path: expand variables, handle relative paths.

    Args:
        path: Path string
        base_dir: Base directory for relative paths

    Returns:
        Resolved Path object
    """
    expanded = _expand_path(path)
    p = Path(expanded)

    if p.is_absolute():
        return p

    if base_dir:
        return Path(base_dir) / p

    return p


# ============================================================================
# Global Config Instance
# ============================================================================

_global_config: Optional[TriGuardConfig] = None


def get_config() -> TriGuardConfig:
    """Get global config instance (creates default if not set)"""
    global _global_config
    if _global_config is None:
        _global_config = TriGuardConfig()
    return _global_config


def set_config(config: TriGuardConfig):
    """Set global config instance"""
    global _global_config
    _global_config = config


def init_config(
    config_path: Optional[str] = None,
    project_root: Optional[str] = None,
    codeql_rules_path: Optional[str] = None,
    codeql_packages_dir: Optional[str] = None
) -> TriGuardConfig:
    """
    Initialize global config with optional overrides.

    Priority (highest to lowest):
    1. Explicit parameters (project_root, codeql_rules_path, etc.)
    2. YAML config file
    3. Default values

    Args:
        config_path: Path to YAML config file
        project_root: Override project root
        codeql_rules_path: Override CodeQL rules path
        codeql_packages_dir: Override CodeQL packages directory

    Returns:
        Initialized TriGuardConfig
    """
    # Load base config
    if config_path:
        config = load_config(config_path)
    else:
        config = TriGuardConfig()

    # Apply overrides
    if project_root:
        config.project.root = _expand_path(project_root)
    if codeql_rules_path:
        config.rules.codeql_rules_path = _expand_path(codeql_rules_path)
    if codeql_packages_dir:
        config.rules.codeql_packages_dir = _expand_path(codeql_packages_dir)

    set_config(config)
    return config
