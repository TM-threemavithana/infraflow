#!/usr/bin/env python3
"""
InfraFlow Structural Terraform Cloud-Free Safety Validator

Performs strict, per-file and per-run static structural AST validation of Terraform modules
and native test files before any `terraform test` invocation.
Replaces regex matching with an explicit structural tokenizer and AST parser.
Ensures plan-only execution across all modules, prevents provisioner execution,
enforces strict provider allowlisting, validates run.providers / run.module,
and strictly enforces repository-root-relative path classification.
"""

import os
import sys
import json
import argparse
from pathlib import Path
from typing import Any, List, Dict, Set, Tuple, Optional

# Explicit repository root
REPO_ROOT = Path(__file__).resolve().parent.parent

# Approved cloud reference modules mapped to their required mock provider
APPROVED_CLOUD_MODULES = {
    "examples/aws-reference-module": "aws",
    "examples/azure-reference-module": "azurerm",
    "examples/gcp-reference-module": "google",
}

# Approved cloud-free module repository paths
APPROVED_CLOUD_FREE_MODULES = {
    "examples/cloud-free-module",
    "templates/consumer-repository/terraform",
}

# Explicit allowlist of approved local providers for cloud-free modules.
# All unapproved or external providers (including AWS, Azure, GCP, Kubernetes,
# Docker, HTTP, Vault, etc.) are strictly rejected by default.
APPROVED_LOCAL_PROVIDERS = {
    "local",
    "random",
    "null",
    "time",
    "tls",
    "template",
}

# Approved provider source addresses for cloud-free modules
APPROVED_LOCAL_PROVIDER_SOURCES = {
    "hashicorp/local",
    "hashicorp/random",
    "hashicorp/null",
    "hashicorp/time",
    "hashicorp/tls",
    "hashicorp/template",
}

# Canonical approved cloud provider source addresses mapped by cloud provider identifier
APPROVED_CLOUD_PROVIDER_SOURCES = {
    "aws": {"hashicorp/aws"},
    "azurerm": {"hashicorp/azurerm"},
    "google": {"hashicorp/google", "hashicorp/google-beta"},
}

# Canonical approved cloud provider names mapped by cloud provider identifier
APPROVED_CLOUD_PROVIDERS = {
    "aws": {"aws"},
    "azurerm": {"azurerm"},
    "google": {"google", "google-beta"},
}

# Permitted local resource prefixes for cloud-free modules
ALLOWED_LOCAL_RESOURCE_PREFIXES = {
    "terraform_data",
    "null_resource",
    "local_",
    "random_",
    "time_",
}

# Permitted local data source prefixes for cloud-free modules
ALLOWED_LOCAL_DATA_PREFIXES = {
    "local_",
    "archive_",
    "template_",
    "null_",
}

# Known cloud providers for isolation checks
KNOWN_CLOUD_PROVIDERS = {"aws", "azurerm", "azuread", "google", "google-beta", "alicloud", "oci"}

class SafetyViolation(Exception):
    """Raised when a safety invariant or policy rule is violated."""
    pass

# Token types
class TokenType:
    IDENT = "IDENT"
    STRING = "STRING"
    NUMBER = "NUMBER"
    LBRACE = "LBRACE"      # {
    RBRACE = "RBRACE"      # }
    LBRACKET = "LBRACKET"  # [
    RBRACKET = "RBRACKET"  # ]
    LPAREN = "LPAREN"      # (
    RPAREN = "RPAREN"      # )
    EQUALS = "EQUALS"      # =
    COLON = "COLON"        # :
    COMMA = "COMMA"        # ,
    DOT = "DOT"            # .

class Token:
    def __init__(self, type_: str, value: str, line: int, col: int):
        self.type = type_
        self.value = value
        self.line = line
        self.col = col

    def __repr__(self):
        return f"Token({self.type}, {repr(self.value)}, L{self.line}:C{self.col})"

class HclBlock:
    def __init__(self, block_type: str, labels: List[str], body: List[Any], line: int):
        self.block_type = block_type
        self.labels = labels
        self.body = body  # list of HclBlock and HclAttribute
        self.line = line

    def get_blocks(self, block_type: Optional[str] = None) -> List["HclBlock"]:
        res = []
        for item in self.body:
            if isinstance(item, HclBlock):
                if block_type is None or item.block_type == block_type:
                    res.append(item)
        return res

    def get_attributes(self) -> Dict[str, Any]:
        attrs = {}
        for item in self.body:
            if isinstance(item, HclAttribute):
                attrs[item.name] = item.value
        return attrs

    def __repr__(self):
        return f"HclBlock({self.block_type}, {self.labels}, len(body)={len(self.body)})"

class HclAttribute:
    def __init__(self, name: str, value: Any, line: int):
        self.name = name
        self.value = value
        self.line = line

    def __repr__(self):
        return f"HclAttribute({self.name} = {repr(self.value)})"

def tokenize_hcl(content: str) -> List[Token]:
    """
    Tokenize HCL code into a stream of tokens, completely stripping single-line
    (#, //) and multi-line (/* ... */) comments, and isolating string literals.
    """
    tokens = []
    i = 0
    n = len(content)
    line = 1
    col = 1

    while i < n:
        ch = content[i]

        # Whitespace
        if ch in (' ', '\t', '\r'):
            i += 1
            col += 1
            continue

        if ch == '\n':
            i += 1
            line += 1
            col = 1
            continue

        # Single-line comment (# or //)
        if ch == '#' or (ch == '/' and i + 1 < n and content[i + 1] == '/'):
            while i < n and content[i] != '\n':
                i += 1
            continue

        # Multi-line block comment (/* ... */)
        if ch == '/' and i + 1 < n and content[i + 1] == '*':
            start_line, start_col = line, col
            i += 2
            col += 2
            closed = False
            while i < n:
                if content[i] == '*' and i + 1 < n and content[i + 1] == '/':
                    i += 2
                    col += 2
                    closed = True
                    break
                if content[i] == '\n':
                    line += 1
                    col = 1
                    i += 1
                else:
                    col += 1
                    i += 1
            if not closed:
                raise SafetyViolation(f"Unclosed block comment starting at line {start_line}:{start_col}")
            continue

        # Quoted string literal ("...")
        if ch == '"':
            start_line, start_col = line, col
            i += 1
            col += 1
            chars = []
            closed = False
            while i < n:
                curr = content[i]
                if curr == '\\':
                    if i + 1 < n:
                        chars.append(content[i + 1])
                        i += 2
                        col += 2
                        continue
                    else:
                        i += 1
                        col += 1
                        break
                elif curr == '"':
                    i += 1
                    col += 1
                    closed = True
                    break
                elif curr == '\n':
                    chars.append(curr)
                    i += 1
                    line += 1
                    col = 1
                else:
                    chars.append(curr)
                    i += 1
                    col += 1
            if not closed:
                raise SafetyViolation(f"Unclosed string literal starting at line {start_line}:{start_col}")
            tokens.append(Token(TokenType.STRING, "".join(chars), start_line, start_col))
            continue

        # Heredoc string literal (<<-EOF or <<EOF)
        if ch == '<' and i + 1 < n and content[i + 1] == '<':
            start_line, start_col = line, col
            indented = False
            i += 2
            col += 2
            if i < n and content[i] == '-':
                indented = True
                i += 1
                col += 1
            # Read delimiter name
            delim_chars = []
            while i < n and (content[i].isalnum() or content[i] == '_'):
                delim_chars.append(content[i])
                i += 1
                col += 1
            delimiter = "".join(delim_chars)
            if not delimiter:
                tokens.append(Token(TokenType.IDENT, "<<", start_line, start_col))
                continue
            # Consume rest of line
            while i < n and content[i] != '\n':
                i += 1
            if i < n and content[i] == '\n':
                i += 1
                line += 1
                col = 1
            # Collect heredoc body until end delimiter line
            doc_lines = []
            closed = False
            while i < n:
                line_start = i
                while i < n and content[i] != '\n':
                    i += 1
                line_text = content[line_start:i]
                if i < n and content[i] == '\n':
                    i += 1
                    line += 1
                    col = 1
                check_text = line_text.strip() if indented else line_text.rstrip('\r')
                if check_text == delimiter:
                    closed = True
                    break
                doc_lines.append(line_text)
            if not closed:
                raise SafetyViolation(f"Unclosed heredoc '<<{'-' if indented else ''}{delimiter}' starting at line {start_line}")
            tokens.append(Token(TokenType.STRING, "\n".join(doc_lines), start_line, start_col))
            continue

        # Delimiters and operators
        if ch == '{':
            tokens.append(Token(TokenType.LBRACE, "{", line, col))
            i += 1
            col += 1
            continue
        if ch == '}':
            tokens.append(Token(TokenType.RBRACE, "}", line, col))
            i += 1
            col += 1
            continue
        if ch == '[':
            tokens.append(Token(TokenType.LBRACKET, "[", line, col))
            i += 1
            col += 1
            continue
        if ch == ']':
            tokens.append(Token(TokenType.RBRACKET, "]", line, col))
            i += 1
            col += 1
            continue
        if ch == '(':
            tokens.append(Token(TokenType.LPAREN, "(", line, col))
            i += 1
            col += 1
            continue
        if ch == ')':
            tokens.append(Token(TokenType.RPAREN, ")", line, col))
            i += 1
            col += 1
            continue
        if ch == '=':
            tokens.append(Token(TokenType.EQUALS, "=", line, col))
            i += 1
            col += 1
            continue
        if ch == ':':
            tokens.append(Token(TokenType.COLON, ":", line, col))
            i += 1
            col += 1
            continue
        if ch == ',':
            tokens.append(Token(TokenType.COMMA, ",", line, col))
            i += 1
            col += 1
            continue
        if ch == '.':
            tokens.append(Token(TokenType.DOT, ".", line, col))
            i += 1
            col += 1
            continue

        # Numbers
        if ch.isdigit():
            start_line, start_col = line, col
            num_chars = []
            while i < n and (content[i].isdigit() or content[i] == '.'):
                num_chars.append(content[i])
                i += 1
                col += 1
            tokens.append(Token(TokenType.NUMBER, "".join(num_chars), start_line, start_col))
            continue

        # Identifiers (letters, numbers, underscores, hyphens)
        if ch.isalpha() or ch == '_':
            start_line, start_col = line, col
            ident_chars = []
            while i < n and (content[i].isalnum() or content[i] in ('_', '-')):
                ident_chars.append(content[i])
                i += 1
                col += 1
            tokens.append(Token(TokenType.IDENT, "".join(ident_chars), start_line, start_col))
            continue

        # Any other character (skip operators or unhandled characters)
        i += 1
        col += 1

    return tokens

class HclParser:
    """Structural AST parser for HCL token stream."""
    def __init__(self, tokens: List[Token]):
        self.tokens = tokens
        self.pos = 0

    def peek(self, offset: int = 0) -> Optional[Token]:
        idx = self.pos + offset
        if idx < len(self.tokens):
            return self.tokens[idx]
        return None

    def consume(self) -> Token:
        t = self.tokens[self.pos]
        self.pos += 1
        return t

    def _is_statement_start(self) -> bool:
        """Lookahead from current pos to check if it matches an attribute (x =) or block (x {)."""
        tok = self.peek()
        if not tok or tok.type not in (TokenType.IDENT, TokenType.STRING):
            return False

        i = 0
        while True:
            t = self.peek(i)
            if not t or t.type == TokenType.RBRACE:
                return False
            if t.type in (TokenType.EQUALS, TokenType.LBRACE):
                return True
            i += 1

    def parse(self) -> List[Any]:
        items = []
        while self.pos < len(self.tokens):
            tok = self.peek()
            if not tok:
                break
            if tok.type == TokenType.RBRACE:
                raise SafetyViolation(f"Unexpected closing brace '}}' at line {tok.line}:{tok.col}")
            item = self._parse_item()
            if item is not None:
                items.append(item)
        return items

    def _parse_item(self) -> Any:
        tok = self.peek()
        if not tok:
            return None

        # Lookahead to determine whether this item is an attribute or a block.
        # An attribute has '=' before '{' or before '}'.
        # A block has '{' before '=' or no '=' before '{'.
        i = 0
        is_attribute = False
        is_block = False

        while True:
            t = self.peek(i)
            if not t or t.type == TokenType.RBRACE:
                break
            if t.type == TokenType.EQUALS:
                is_attribute = True
                break
            if t.type == TokenType.LBRACE:
                is_block = True
                break
            i += 1

        if is_attribute:
            return self._parse_attribute()
        elif is_block:
            return self._parse_block()
        else:
            self.consume()
            return None

    def _parse_block(self) -> HclBlock:
        type_tok = self.consume()
        block_type = type_tok.value
        labels = []

        while self.pos < len(self.tokens):
            tok = self.peek()
            if not tok:
                raise SafetyViolation(f"Unclosed block '{block_type}' starting at line {type_tok.line}")
            if tok.type == TokenType.LBRACE:
                self.consume()  # Consume '{'
                break
            elif tok.type in (TokenType.IDENT, TokenType.STRING, TokenType.NUMBER):
                labels.append(self.consume().value)
            else:
                self.consume()

        body = []
        closed = False
        while self.pos < len(self.tokens):
            tok = self.peek()
            if not tok:
                break
            if tok.type == TokenType.RBRACE:
                self.consume()  # Consume '}'
                closed = True
                break
            item = self._parse_item()
            if item is not None:
                body.append(item)

        if not closed:
            raise SafetyViolation(f"Unclosed block '{block_type}' starting at line {type_tok.line}")

        return HclBlock(block_type, labels, body, type_tok.line)

    def _parse_attribute(self) -> HclAttribute:
        name_parts = []
        start_line = self.peek().line if self.peek() else 0

        while self.pos < len(self.tokens):
            tok = self.peek()
            if not tok:
                break
            if tok.type == TokenType.EQUALS:
                self.consume()  # Consume '='
                break
            elif tok.type in (TokenType.IDENT, TokenType.STRING):
                name_parts.append(self.consume().value)
            elif tok.type == TokenType.DOT:
                self.consume()
                name_parts.append(".")
            else:
                self.consume()

        attr_name = "".join(name_parts)
        attr_val = self._parse_expression()
        return HclAttribute(attr_name, attr_val, start_line)

    def _parse_expression(self) -> Any:
        tok = self.peek()
        if not tok:
            return None

        # Case 1: Object/Map expression starting with '{'
        if tok.type == TokenType.LBRACE:
            depth = 0
            obj_tokens = []
            while self.pos < len(self.tokens):
                t = self.consume()
                obj_tokens.append(t)
                if t.type == TokenType.LBRACE:
                    depth += 1
                elif t.type == TokenType.RBRACE:
                    depth -= 1
                    if depth == 0:
                        break
            inner_tokens = obj_tokens[1:-1]
            return HclParser(inner_tokens).parse()

        # Case 2: List/Tuple expression starting with '['
        if tok.type == TokenType.LBRACKET:
            depth = 0
            list_tokens = []
            while self.pos < len(self.tokens):
                t = self.consume()
                list_tokens.append(t)
                if t.type == TokenType.LBRACKET:
                    depth += 1
                elif t.type == TokenType.RBRACKET:
                    depth -= 1
                    if depth == 0:
                        break
            return [t.value for t in list_tokens[1:-1] if t.type != TokenType.COMMA]

        # Case 3: Other expressions
        expr_tokens = []
        paren_depth = 0
        bracket_depth = 0
        brace_depth = 0

        while self.pos < len(self.tokens):
            curr = self.peek()
            if not curr:
                break

            if paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
                if curr.type in (TokenType.RBRACE, TokenType.RBRACKET):
                    break
                if expr_tokens:
                    prev = expr_tokens[-1]
                    if curr.line > prev.line and self._is_statement_start():
                        break
                    if curr.type == TokenType.COMMA:
                        self.consume()
                        break

            t = self.consume()
            expr_tokens.append(t)

            if t.type == TokenType.LPAREN:
                paren_depth += 1
            elif t.type == TokenType.RPAREN:
                paren_depth = max(0, paren_depth - 1)
            elif t.type == TokenType.LBRACKET:
                bracket_depth += 1
            elif t.type == TokenType.RBRACKET:
                bracket_depth = max(0, bracket_depth - 1)
            elif t.type == TokenType.LBRACE:
                brace_depth += 1
            elif t.type == TokenType.RBRACE:
                brace_depth = max(0, brace_depth - 1)

        if not expr_tokens:
            return None
        if len(expr_tokens) == 1:
            return expr_tokens[0].value

        # Reconstruct dotted paths without spaces around dots
        res = []
        for t in expr_tokens:
            if res and res[-1] == "." or t.value == ".":
                res.append(t.value)
            elif not res:
                res.append(t.value)
            else:
                res.append(" " + t.value)
        return "".join(res)

def parse_tftest_ast(content: str) -> Tuple[Set[str], Set[Tuple[str, Optional[str]]], List[Tuple[str, str, Optional[str]]], List[Dict[str, Any]]]:
    """
    Parse a .tftest.hcl file into structural AST elements:
      - mock_providers: set of mock provider names declared via mock_provider "<name>" {}
      - mock_provider_aliases: set of (provider_name, alias) tuples
      - real_provider_overrides: list of any override_provider or real provider blocks (type, name, alias)
      - runs: list of run block descriptions {name, command, providers, module_source, line}
    """
    tokens = tokenize_hcl(content)
    parser = HclParser(tokens)
    items = parser.parse()

    mock_providers = set()
    mock_provider_aliases = set()
    real_provider_overrides = []
    runs = []

    for item in items:
        if isinstance(item, HclBlock):
            if item.block_type == "mock_provider":
                if item.labels:
                    prov_name = item.labels[0]
                    mock_providers.add(prov_name)
                    attrs = item.get_attributes()
                    alias_val = attrs.get("alias")
                    mock_provider_aliases.add((prov_name, str(alias_val).strip('"').strip() if alias_val else None))
            elif item.block_type in ("override_provider", "provider"):
                prov_name = item.labels[0] if item.labels else "unknown"
                attrs = item.get_attributes()
                alias_val = attrs.get("alias")
                real_provider_overrides.append((item.block_type, prov_name, str(alias_val).strip('"').strip() if alias_val else None))
            elif item.block_type == "run":
                run_name = item.labels[0] if item.labels else "unnamed_run"
                attrs = item.get_attributes()
                cmd_val = attrs.get("command")

                # Extract providers mapping
                providers_map = {}
                prov_attr = attrs.get("providers")
                if isinstance(prov_attr, list):
                    for sub in prov_attr:
                        if isinstance(sub, HclAttribute):
                            providers_map[sub.name] = str(sub.value).strip()
                elif isinstance(prov_attr, dict):
                    providers_map = {k: str(v).strip() for k, v in prov_attr.items()}

                # Extract module source from nested module block
                module_source = None
                for mod_block in item.get_blocks("module"):
                    mod_attrs = mod_block.get_attributes()
                    if "source" in mod_attrs:
                        module_source = str(mod_attrs["source"]).strip('"').strip()

                runs.append({
                    "name": run_name,
                    "command": str(cmd_val) if cmd_val is not None else None,
                    "providers": providers_map,
                    "module_source": module_source,
                    "line": item.line,
                })

    return mock_providers, mock_provider_aliases, real_provider_overrides, runs

def check_credentials_isolation():
    """Verify no live cloud credentials are leaked into the environment."""
    suspicious_vars = [
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "ARM_CLIENT_SECRET",
        "AZURE_CLIENT_SECRET",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CREDENTIALS",
        "ARM_SUBSCRIPTION_ID",
        "ARM_TENANT_ID",
        "ARM_CLIENT_ID",
        "GOOGLE_PROJECT",
    ]
    for var in suspicious_vars:
        val = os.environ.get(var)
        if val and len(val.strip()) > 0:
            raise SafetyViolation(
                f"Security Violation: Credential environment variable '{var}' is populated. "
                "Refusing execution to maintain cloud-free invariant."
            )

def classify_module(
    module_dir: Path,
    explicit_mode: Optional[str] = None,
    repo_root: Optional[Path] = None,
) -> Tuple[str, Optional[str]]:
    """
    Classify module path into ('cloud', provider_name) or ('cloud_free', None).
    Uses strict repository-root-relative path matching.
    Rejects arbitrary external directories even if their basename matches an approved name.
    """
    if explicit_mode:
        if explicit_mode == "cloud_free":
            return ("cloud_free", None)
        elif explicit_mode in APPROVED_CLOUD_MODULES.values():
            return ("cloud", explicit_mode)
        else:
            raise SafetyViolation(f"Invalid explicit mode/provider '{explicit_mode}'")

    target_dir = module_dir.resolve()
    root_dir = (repo_root or REPO_ROOT).resolve()

    try:
        rel_path = target_dir.relative_to(root_dir)
        rel_path_str = str(rel_path).replace("\\", "/")
    except ValueError:
        raise SafetyViolation(
            f"Security Policy Violation: Module path '{target_dir}' is outside repository root '{root_dir}'. "
            "Arbitrary external directories are strictly rejected."
        )

    if rel_path_str in APPROVED_CLOUD_MODULES:
        return ("cloud", APPROVED_CLOUD_MODULES[rel_path_str])

    if rel_path_str in APPROVED_CLOUD_FREE_MODULES:
        return ("cloud_free", None)

    # Fail closed: reject unknown paths by default
    raise SafetyViolation(
        f"Security Policy Violation: Unrecognized or unapproved module path '{rel_path_str}'. "
        "Platform safety policy rejects arbitrary or unapproved module paths by default. "
        "Basename matching is prohibited; modules must reside at registered repository-relative paths: "
        f"{sorted(list(APPROVED_CLOUD_MODULES.keys()) + list(APPROVED_CLOUD_FREE_MODULES))}."
    )

def find_all_test_files(module_dir: Path) -> List[Path]:
    """
    Find all test files discoverable by `terraform test`.
    Inspects module root and tests/ directory.
    Rejects any .tftest.json files.
    """
    test_files = []

    # 1. Module root
    for item in module_dir.iterdir():
        if item.is_file():
            if item.suffix == ".json" and ".tftest" in item.name:
                raise SafetyViolation(
                    f"Unsupported test file format: '{item.relative_to(module_dir)}'. "
                    "JSON test files (.tftest.json) are rejected under platform safety policy. Use .tftest.hcl."
                )
            if item.name.endswith(".tftest.hcl"):
                test_files.append(item)

    # 2. tests/ directory
    tests_dir = module_dir / "tests"
    if tests_dir.exists() and tests_dir.is_dir():
        for root, _, files in os.walk(tests_dir):
            for file in files:
                p = Path(root) / file
                if p.suffix == ".json" and ".tftest" in file:
                    raise SafetyViolation(
                        f"Unsupported test file format: '{p.relative_to(module_dir)}'. "
                        "JSON test files (.tftest.json) are rejected under platform safety policy. Use .tftest.hcl."
                    )
                if file.endswith(".tftest.hcl"):
                    test_files.append(p)

    return sorted(test_files)

def validate_test_file(
    tf: Path,
    classification: str,
    cloud_provider: Optional[str],
    module_dir: Path,
    repo_root: Path,
):
    """
    Validate a single test file using structural AST.
    Enforces plan-only execution across all modules (cloud and cloud-free).
    Enforces mock provider boundaries, provider mappings, and alternate module targets.
    """
    rel_path = tf.relative_to(module_dir)
    try:
        content = tf.read_text(encoding="utf-8")
    except Exception as e:
        raise SafetyViolation(f"Could not read test file '{rel_path}': {e}")

    mock_providers, mock_provider_aliases, overrides, runs = parse_tftest_ast(content)

    # 1. Enforce non-empty test suite
    if not runs:
        raise SafetyViolation(
            f"Safety Violation: Test file '{rel_path}' does not contain any 'run' blocks."
        )

    # 2. Enforce explicit plan-only execution across ALL modules (cloud and cloud-free)
    for run in runs:
        cmd = run["command"]
        run_name = run["name"]
        if cmd is None:
            raise SafetyViolation(
                f"Implicit Apply Violation: In '{rel_path}', run \"{run_name}\" omits 'command'. "
                "Terraform defaults omitted command to 'apply'. "
                "All runs in both cloud and cloud-free modules must explicitly state 'command = plan'."
            )
        if cmd.lower() != "plan":
            raise SafetyViolation(
                f"Execution Safety Violation: In '{rel_path}', run \"{run_name}\" specifies 'command = {cmd}'. "
                "Non-plan executions are strictly forbidden in CI. Must explicitly specify 'command = plan'."
            )

    # 3. Cloud module specific validations
    if classification == "cloud":
        if cloud_provider not in mock_providers:
            raise SafetyViolation(
                f"Per-File Safety Violation: Test file '{rel_path}' does not declare required "
                f"mock_provider \"{cloud_provider}\". All cloud test files must independently declare mocks."
            )

        if overrides:
            for override_type, prov, alias in overrides:
                raise SafetyViolation(
                    f"Security Violation: Test file '{rel_path}' declares unsafe '{override_type} \"{prov}\"'. "
                    "Real provider overrides and unapproved provider blocks are strictly prohibited."
                )

        # Validate run.providers and run.module in cloud tests
        for run in runs:
            run_name = run["name"]

            # Validate providers mapping
            for p_name, target in run["providers"].items():
                if "." in target:
                    tgt_prov, tgt_alias = target.split(".", 1)
                else:
                    tgt_prov, tgt_alias = target, None

                # Must map strictly to an explicitly declared mock_provider
                if (tgt_prov, tgt_alias) not in mock_provider_aliases:
                    raise SafetyViolation(
                        f"Security Violation: In '{rel_path}', run \"{run_name}\" maps provider \"{p_name}\" "
                        f"to unapproved or real configuration \"{target}\". "
                        "Mocked providers cannot be bypassed via aliases."
                    )

            # Validate alternate module targets
            if run["module_source"]:
                source_str = run["module_source"]
                if not (source_str.startswith("./") or source_str.startswith("../")):
                    raise SafetyViolation(
                        f"Security Violation in '{rel_path}': run \"{run_name}\" specifies unapproved "
                        f"external module target \"{source_str}\". "
                        "Only local verified module targets within the approved module boundary are permitted."
                    )
                target_path = (tf.parent / source_str).resolve()
                if not target_path.exists() or not target_path.is_dir():
                    raise SafetyViolation(
                        f"Security Violation in '{rel_path}': run \"{run_name}\" targets non-existent "
                        f"module path \"{source_str}\"."
                    )
                try:
                    target_path.relative_to(repo_root)
                except ValueError:
                    raise SafetyViolation(
                        f"Security Violation in '{rel_path}': run \"{run_name}\" targets module outside "
                        f"repository boundary: \"{source_str}\"."
                    )
                try:
                    target_path.relative_to(module_dir.resolve())
                except ValueError:
                    raise SafetyViolation(
                        f"Security Violation in '{rel_path}': run \"{run_name}\" targets module outside "
                        f"the approved module boundary: \"{source_str}\"."
                    )
                # Recursively validate target local module under the cloud safety policy
                validate_cloud_module_files(target_path, cloud_provider, repo_root)

    # 4. Cloud-free module specific validations
    else:
        # Reject cloud mocks in cloud-free test files
        for mp in mock_providers:
            if mp.lower() not in APPROVED_LOCAL_PROVIDERS:
                raise SafetyViolation(
                    f"Cloud-Free Violation in test file '{tf.name}': declared mock_provider \"{mp}\". "
                    "Cloud-free modules must not require or declare cloud mocks."
                )

        # Reject unapproved provider blocks in cloud-free test files
        for override_type, prov, alias in overrides:
            if prov.lower() not in APPROVED_LOCAL_PROVIDERS:
                raise SafetyViolation(
                    f"Cloud-Free Violation in test file '{tf.name}': declared provider \"{prov}\"."
                )

        # Validate run.providers and run.module in cloud-free tests
        for run in runs:
            run_name = run["name"]

            # Reject unapproved providers mappings
            for p_name, target in run["providers"].items():
                if "." in target:
                    tgt_prov, _ = target.split(".", 1)
                else:
                    tgt_prov = target
                if p_name.lower() not in APPROVED_LOCAL_PROVIDERS or tgt_prov.lower() not in APPROVED_LOCAL_PROVIDERS:
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': run \"{run_name}\" defines unapproved "
                        f"providers mapping for \"{p_name}\"."
                    )

            # Reject unapproved alternate module targets
            if run["module_source"]:
                source_str = run["module_source"]
                if not (source_str.startswith("./") or source_str.startswith("../")):
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': run \"{run_name}\" specifies unapproved "
                        f"external module source \"{source_str}\". Only local verified modules are permitted."
                    )
                target_path = (tf.parent / source_str).resolve()
                if not target_path.exists() or not target_path.is_dir():
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': run \"{run_name}\" targets non-existent "
                        f"module path \"{source_str}\"."
                    )
                try:
                    target_path.relative_to(repo_root)
                except ValueError:
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': run \"{run_name}\" targets module outside "
                        f"repository boundary: \"{source_str}\"."
                    )
                try:
                    target_path.relative_to(module_dir.resolve())
                except ValueError:
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': run \"{run_name}\" targets module outside "
                        f"the approved module boundary: \"{source_str}\"."
                    )
                # Recursively validate target local module as cloud-free
                validate_cloud_free_module_files(target_path, repo_root)

def inspect_cloud_tf_hcl_file(tf_file: Path, module_dir: Path, cloud_provider: str) -> List[str]:
    """
    Parse and validate a .tf HCL configuration file for cloud module safety.
    Enforces canonical cloud provider source addresses, provider alias prohibition,
    external data source rejection, resource containment, provisioner prevention,
    and local module source verification.
    """
    rel_path = tf_file.relative_to(module_dir)
    try:
        content = tf_file.read_text(encoding="utf-8")
    except Exception as e:
        raise SafetyViolation(f"Could not read configuration file '{rel_path}': {e}")

    tokens = tokenize_hcl(content)
    parser = HclParser(tokens)
    items = parser.parse()

    canonical_cloud = APPROVED_CLOUD_PROVIDERS.get(cloud_provider, set())
    allowed_providers = canonical_cloud | APPROVED_LOCAL_PROVIDERS
    canonical_sources = APPROVED_CLOUD_PROVIDER_SOURCES.get(cloud_provider, set())
    allowed_sources = canonical_sources | APPROVED_LOCAL_PROVIDER_SOURCES

    discovered_local_modules = []

    for item in items:
        if not isinstance(item, HclBlock):
            continue

        # 1. Resource declarations: resource "<type>" "<name>"
        if item.block_type == "resource":
            if not item.labels:
                raise SafetyViolation(f"Malformed resource declaration in '{rel_path}' at line {item.line}")
            rtype = item.labels[0].lower()
            rname = item.labels[1] if len(item.labels) > 1 else "unnamed"

            # Check resource type: must match cloud provider or allowed local prefix
            is_cloud_res = False
            if cloud_provider == "google":
                is_cloud_res = rtype.startswith("google_") or rtype.startswith("google-beta_")
            elif cloud_provider == "azurerm":
                is_cloud_res = rtype.startswith("azurerm_") or rtype.startswith("azuread_")
            elif cloud_provider == "aws":
                is_cloud_res = rtype.startswith("aws_")

            is_local = any(rtype == prefix or rtype.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not (is_cloud_res or is_local):
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': declares unapproved resource type \"{rtype}\". "
                    f"Reference modules are restricted to {cloud_provider} and approved local resources."
                )

            # Prevent provisioner execution
            for nested in item.body:
                if isinstance(nested, HclBlock) and nested.block_type == "provisioner":
                    prov_type = nested.labels[0] if nested.labels else "unknown"
                    raise SafetyViolation(
                        f"Provisioner Security Violation in '{rel_path}': resource \"{rtype}.{rname}\" defines "
                        f"provisioner \"{prov_type}\". "
                        "Provisioners (local-exec, remote-exec, file) are strictly forbidden in CI reference modules."
                    )

        # 2. Data source declarations: data "<type>" "<name>"
        elif item.block_type == "data":
            if not item.labels:
                raise SafetyViolation(f"Malformed data source declaration in '{rel_path}' at line {item.line}")
            dtype = item.labels[0].lower()

            # Reject external data source
            if dtype == "external" or dtype.startswith("external_"):
                raise SafetyViolation(
                    f"External Data Source Violation in '{rel_path}': declares forbidden data source \"{dtype}\". "
                    "data \"external\" allows arbitrary local process execution and is strictly prohibited in CI modules."
                )

            is_cloud_data = False
            if cloud_provider == "google":
                is_cloud_data = dtype.startswith("google_") or dtype.startswith("google-beta_")
            elif cloud_provider == "azurerm":
                is_cloud_data = dtype.startswith("azurerm_") or dtype.startswith("azuread_")
            elif cloud_provider == "aws":
                is_cloud_data = dtype.startswith("aws_")

            is_allowed_local = any(dtype.startswith(prefix) for prefix in ALLOWED_LOCAL_DATA_PREFIXES)
            if not (is_cloud_data or is_allowed_local):
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': declares unapproved data source \"{dtype}\". "
                    f"Reference modules are restricted to {cloud_provider} and approved local data sources."
                )

        # 3. Provider blocks: provider "<name>" { ... }
        elif item.block_type == "provider":
            prov_name = item.labels[0].lower() if item.labels else "unknown"
            if prov_name not in allowed_providers:
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': declares unapproved provider \"{prov_name}\". "
                    f"Permitted providers for {cloud_provider} module: {sorted(allowed_providers)}."
                )
            attrs = item.get_attributes()
            if "alias" in attrs:
                alias_val = attrs["alias"]
                raise SafetyViolation(
                    f"Security Violation in '{rel_path}': declares unapproved provider alias \"{alias_val}\". "
                    "Real provider aliases in cloud reference modules are strictly prohibited to prevent mock bypass."
                )

        # 4. Terraform block: required_providers
        elif item.block_type == "terraform":
            for sub in item.get_blocks("required_providers"):
                for attr in sub.body:
                    if isinstance(attr, HclAttribute):
                        prov_key = attr.name.lower()
                        if isinstance(attr.value, list):
                            for sub_item in attr.value:
                                if isinstance(sub_item, HclAttribute) and sub_item.name == "source":
                                    source_val = str(sub_item.value).lower().strip('"')
                                    if "external" in source_val:
                                        raise SafetyViolation(
                                            f"External Provider Violation in '{rel_path}': requires forbidden provider source \"{sub_item.value}\". "
                                            "hashicorp/external is strictly prohibited in CI modules."
                                        )
                                    if source_val not in allowed_sources:
                                        raise SafetyViolation(
                                            f"Cloud Module Violation in '{rel_path}': requires unapproved provider source \"{sub_item.value}\". "
                                            f"Permitted provider sources for {cloud_provider} module: {sorted(allowed_sources)}."
                                        )
                        if prov_key not in allowed_providers:
                            raise SafetyViolation(
                                f"Cloud Module Violation in '{rel_path}': declares unapproved provider \"{prov_key}\" in required_providers. "
                                f"Permitted providers: {sorted(allowed_providers)}."
                            )
                    elif isinstance(attr, HclBlock):
                        prov_key = attr.block_type.lower()
                        attrs = attr.get_attributes()
                        if "source" in attrs:
                            source_val = str(attrs["source"]).lower().strip('"')
                            if "external" in source_val:
                                raise SafetyViolation(
                                    f"External Provider Violation in '{rel_path}': requires forbidden provider source \"{attrs['source']}\". "
                                    "hashicorp/external is strictly prohibited in CI modules."
                                )
                            if source_val not in allowed_sources:
                                raise SafetyViolation(
                                    f"Cloud Module Violation in '{rel_path}': requires unapproved provider source \"{attrs['source']}\". "
                                    f"Permitted provider sources for {cloud_provider} module: {sorted(allowed_sources)}."
                                )
                        if prov_key not in allowed_providers:
                            raise SafetyViolation(
                                f"Cloud Module Violation in '{rel_path}': declares unapproved provider \"{prov_key}\" in required_providers. "
                                f"Permitted providers: {sorted(allowed_providers)}."
                            )

        # 5. Module blocks: module "<name>" { source = "..." }
        elif item.block_type == "module":
            mod_name = item.labels[0] if item.labels else "unnamed_module"
            attrs = item.get_attributes()
            source = attrs.get("source")
            if source is None:
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': module \"{mod_name}\" omits required 'source' attribute."
                )
            source_str = str(source).strip()
            if not (source_str.startswith("./") or source_str.startswith("../")):
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': unapproved external module source \"{source_str}\". "
                    "Reference modules may only reference local verified modules."
                )
            discovered_local_modules.append(source_str)

    return discovered_local_modules

def inspect_cloud_tf_json_file(json_file: Path, module_dir: Path, cloud_provider: str) -> List[str]:
    """
    Parse and validate a .tf.json configuration file for cloud module safety.
    Enforces canonical cloud provider source addresses, provider alias prohibition,
    external data source rejection, resource containment, provisioner prevention,
    and local module source verification.
    """
    rel_path = json_file.relative_to(module_dir)
    try:
        content = json_file.read_text(encoding="utf-8")
        data = json.loads(content)
    except Exception as e:
        raise SafetyViolation(f"Malformed or unreadable Terraform JSON file '{rel_path}': {e}")

    if not isinstance(data, dict):
        raise SafetyViolation(f"Terraform JSON file '{rel_path}' must contain a top-level JSON object.")

    canonical_cloud = APPROVED_CLOUD_PROVIDERS.get(cloud_provider, set())
    allowed_providers = canonical_cloud | APPROVED_LOCAL_PROVIDERS
    canonical_sources = APPROVED_CLOUD_PROVIDER_SOURCES.get(cloud_provider, set())
    allowed_sources = canonical_sources | APPROVED_LOCAL_PROVIDER_SOURCES

    discovered_local_modules = []

    # 1. Resources
    resource_section = data.get("resource", {})
    res_list = []
    if isinstance(resource_section, dict):
        res_list.append(resource_section)
    elif isinstance(resource_section, list):
        res_list.extend([x for x in resource_section if isinstance(x, dict)])

    for entry in res_list:
        for rtype, instances in entry.items():
            rtype_lower = rtype.lower()
            is_cloud_res = False
            if cloud_provider == "google":
                is_cloud_res = rtype_lower.startswith("google_") or rtype_lower.startswith("google-beta_")
            elif cloud_provider == "azurerm":
                is_cloud_res = rtype_lower.startswith("azurerm_") or rtype_lower.startswith("azuread_")
            elif cloud_provider == "aws":
                is_cloud_res = rtype_lower.startswith("aws_")

            is_local = any(rtype_lower == prefix or rtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not (is_cloud_res or is_local):
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': declares unapproved resource type \"{rtype}\". "
                    f"Reference modules are restricted to {cloud_provider} and approved local resources."
                )
            if isinstance(instances, dict):
                for rname, inst_config in instances.items():
                    if isinstance(inst_config, dict) and "provisioner" in inst_config:
                        raise SafetyViolation(
                            f"Provisioner Security Violation in '{rel_path}': resource \"{rtype}.{rname}\" defines provisioner. "
                            "Provisioners (local-exec, remote-exec, file) are strictly forbidden in CI reference modules."
                        )

    # 2. Data sources
    data_section = data.get("data", {})
    data_list = []
    if isinstance(data_section, dict):
        data_list.append(data_section)
    elif isinstance(data_section, list):
        data_list.extend([x for x in data_section if isinstance(x, dict)])

    for entry in data_list:
        for dtype in entry.keys():
            dtype_lower = dtype.lower()
            if dtype_lower == "external" or dtype_lower.startswith("external_"):
                raise SafetyViolation(
                    f"External Data Source Violation in '{rel_path}': declares forbidden data source \"{dtype}\". "
                    "data \"external\" allows arbitrary local process execution and is strictly prohibited in CI modules."
                )
            is_cloud_data = False
            if cloud_provider == "google":
                is_cloud_data = dtype_lower.startswith("google_") or dtype_lower.startswith("google-beta_")
            elif cloud_provider == "azurerm":
                is_cloud_data = dtype_lower.startswith("azurerm_") or dtype_lower.startswith("azuread_")
            elif cloud_provider == "aws":
                is_cloud_data = dtype_lower.startswith("aws_")

            is_allowed_local = any(dtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_DATA_PREFIXES)
            if not (is_cloud_data or is_allowed_local):
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': declares unapproved data source \"{dtype}\". "
                    f"Reference modules are restricted to {cloud_provider} and approved local data sources."
                )

    # 3. Provider blocks
    provider_section = data.get("provider", {})
    prov_list = []
    if isinstance(provider_section, dict):
        prov_list.append(provider_section)
    elif isinstance(provider_section, list):
        prov_list.extend([x for x in provider_section if isinstance(x, dict)])

    for entry in prov_list:
        for prov, configs in entry.items():
            if prov.lower() not in allowed_providers:
                raise SafetyViolation(
                    f"Cloud Module Violation in '{rel_path}': declares unapproved provider \"{prov}\". "
                    f"Permitted providers for {cloud_provider} module: {sorted(allowed_providers)}."
                )
            cfgs = configs if isinstance(configs, list) else [configs]
            for c in cfgs:
                if isinstance(c, dict) and "alias" in c:
                    raise SafetyViolation(
                        f"Security Violation in '{rel_path}': declares unapproved provider alias \"{c['alias']}\". "
                        "Real provider aliases in cloud reference modules are strictly prohibited to prevent mock bypass."
                    )

    # 4. Terraform block: required_providers
    tf_section = data.get("terraform", {})
    tf_entries = tf_section if isinstance(tf_section, list) else [tf_section]
    for tf_entry in tf_entries:
        if isinstance(tf_entry, dict):
            req_provs = tf_entry.get("required_providers", {})
            if isinstance(req_provs, dict):
                for prov_name, prov_spec in req_provs.items():
                    if isinstance(prov_spec, dict):
                        source = str(prov_spec.get("source", "")).lower().strip('"')
                        if "external" in source:
                            raise SafetyViolation(
                                f"External Provider Violation in '{rel_path}': requires forbidden provider source \"{prov_spec.get('source')}\". "
                                "hashicorp/external is strictly prohibited in CI modules."
                            )
                        if source and source not in allowed_sources:
                            raise SafetyViolation(
                                f"Cloud Module Violation in '{rel_path}': requires unapproved provider source \"{prov_spec.get('source')}\". "
                                f"Permitted provider sources for {cloud_provider} module: {sorted(allowed_sources)}."
                            )
                    if prov_name.lower() not in allowed_providers:
                        raise SafetyViolation(
                            f"Cloud Module Violation in '{rel_path}': declares unapproved provider \"{prov_name}\" in required_providers. "
                            f"Permitted providers: {sorted(allowed_providers)}."
                        )

    # 5. Modules
    module_section = data.get("module", {})
    if isinstance(module_section, dict):
        for mod_name, mod_spec in module_section.items():
            if isinstance(mod_spec, dict):
                source = mod_spec.get("source")
                if not source:
                    raise SafetyViolation(
                        f"Cloud Module Violation in '{rel_path}': module \"{mod_name}\" omits required 'source' attribute."
                    )
                source_str = str(source).strip()
                if not (source_str.startswith("./") or source_str.startswith("../")):
                    raise SafetyViolation(
                        f"Cloud Module Violation in '{rel_path}': unapproved external module source \"{source_str}\". "
                        "Reference modules may only reference local verified modules."
                    )
                discovered_local_modules.append(source_str)

    return discovered_local_modules

def validate_cloud_module_files(module_dir: Path, cloud_provider: str, repo_root: Path):
    """
    Recursively validate all configuration files (*.tf and *.tf.json) in cloud reference modules,
    including nested submodules and referenced local modules.
    Enforces canonical cloud provider sources, provider alias prohibition, external data source
    rejection, resource containment, provisioner prevention, and module boundary containment.
    """
    visited_dirs = set()
    dirs_to_visit = [module_dir]
    all_config_files = []

    while dirs_to_visit:
        curr_dir = dirs_to_visit.pop(0).resolve()
        if curr_dir in visited_dirs:
            continue
        visited_dirs.add(curr_dir)

        if not curr_dir.exists() or not curr_dir.is_dir():
            raise SafetyViolation(f"Referenced module directory does not exist: '{curr_dir}'")

        try:
            curr_dir.relative_to(repo_root)
        except ValueError:
            raise SafetyViolation(
                f"Referenced module directory '{curr_dir}' resolves outside repository root '{repo_root}'"
            )

        # Ensure referenced directory does not escape module_dir boundary
        try:
            curr_dir.relative_to(module_dir.resolve())
        except ValueError:
            raise SafetyViolation(
                f"Security Violation: Referenced module directory '{curr_dir}' is outside the approved "
                f"module boundary '{module_dir.name}'."
            )

        ignored_names = {".git", ".terraform", ".venv", "__pycache__", "node_modules", "tests"}
        dir_files = []
        for root, dirs, files in os.walk(curr_dir):
            dirs[:] = [d for d in dirs if d not in ignored_names and not d.startswith(".")]
            for file in files:
                if file.endswith(".tf") or file.endswith(".tf.json"):
                    dir_files.append(Path(root) / file)

        if curr_dir == module_dir.resolve() and not dir_files:
            raise SafetyViolation(
                f"No Terraform configuration files (*.tf, *.tf.json) found in cloud module '{module_dir.name}'"
            )

        all_config_files.extend(dir_files)

        for cfg_file in dir_files:
            if cfg_file.name.endswith(".tf.json"):
                local_sources = inspect_cloud_tf_json_file(cfg_file, module_dir, cloud_provider)
            else:
                local_sources = inspect_cloud_tf_hcl_file(cfg_file, module_dir, cloud_provider)

            for l_source in local_sources:
                target_path = (cfg_file.parent / l_source).resolve()
                if not target_path.exists() or not target_path.is_dir():
                    raise SafetyViolation(
                        f"Cloud Module Violation in '{cfg_file.relative_to(module_dir)}': "
                        f"referenced local module path \"{l_source}\" does not exist."
                    )
                if target_path not in visited_dirs:
                    dirs_to_visit.append(target_path)

def inspect_tf_hcl_file(tf_file: Path, module_dir: Path) -> List[str]:
    """
    Parse and validate a .tf HCL configuration file for cloud-free invariant.
    Enforces strict provider allowlisting, provisioner prevention, resource
    containment, and module source verification.
    Returns any local module source paths discovered for recursive validation.
    """
    rel_path = tf_file.relative_to(module_dir)
    try:
        content = tf_file.read_text(encoding="utf-8")
    except Exception as e:
        raise SafetyViolation(f"Could not read configuration file '{rel_path}': {e}")

    tokens = tokenize_hcl(content)
    parser = HclParser(tokens)
    items = parser.parse()

    discovered_local_modules = []

    for item in items:
        if not isinstance(item, HclBlock):
            continue

        # 1. Resource declarations: resource "<type>" "<name>"
        if item.block_type == "resource":
            if not item.labels:
                raise SafetyViolation(f"Malformed resource declaration in '{rel_path}' at line {item.line}")
            rtype = item.labels[0].lower()
            rname = item.labels[1] if len(item.labels) > 1 else "unnamed"

            # Check resource type allowlist
            is_local = any(rtype == prefix or rtype.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not is_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares non-local resource type \"{rtype}\". "
                    "Cloud-free modules are restricted to demonstrably local resources."
                )

            # Prevent provisioner execution (local-exec, remote-exec, file)
            for nested in item.body:
                if isinstance(nested, HclBlock) and nested.block_type == "provisioner":
                    prov_type = nested.labels[0] if nested.labels else "unknown"
                    raise SafetyViolation(
                        f"Provisioner Security Violation in '{rel_path}': resource \"{rtype}.{rname}\" defines "
                        f"provisioner \"{prov_type}\". "
                        "Provisioners (local-exec, remote-exec, file) are strictly forbidden in CI modules."
                    )

        # 2. Data source declarations: data "<type>" "<name>"
        elif item.block_type == "data":
            if not item.labels:
                raise SafetyViolation(f"Malformed data source declaration in '{rel_path}' at line {item.line}")
            dtype = item.labels[0].lower()
            if dtype == "external" or dtype.startswith("external_"):
                raise SafetyViolation(
                    f"External Data Source Violation in '{rel_path}': declares forbidden data source \"{dtype}\". "
                    "data \"external\" allows arbitrary local process execution and is strictly prohibited in CI modules."
                )
            is_cloud = any(dtype.startswith(f"{cloud}_") or dtype == cloud for cloud in KNOWN_CLOUD_PROVIDERS)
            is_allowed_local = any(dtype.startswith(prefix) for prefix in ALLOWED_LOCAL_DATA_PREFIXES)
            if is_cloud or not is_allowed_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares cloud data source \"{dtype}\". "
                    "Cloud-free modules must not declare cloud data sources."
                )

        # 3. Provider blocks: provider "<name>" { ... }
        elif item.block_type == "provider":
            prov_name = item.labels[0].lower() if item.labels else "unknown"
            if prov_name not in APPROVED_LOCAL_PROVIDERS:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares unapproved provider \"{prov_name}\". "
                    f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDERS)}."
                )

        # 4. Terraform block: required_providers { ... }
        elif item.block_type == "terraform":
            for sub in item.get_blocks("required_providers"):
                for attr in sub.body:
                    if isinstance(attr, HclAttribute):
                        prov_key = attr.name.lower()
                        if isinstance(attr.value, list):
                            for sub_item in attr.value:
                                if isinstance(sub_item, HclAttribute) and sub_item.name == "source":
                                    source_val = str(sub_item.value).lower().strip('"')
                                    if "external" in source_val:
                                        raise SafetyViolation(
                                            f"External Provider Violation in '{rel_path}': requires forbidden provider source \"{sub_item.value}\". "
                                            "hashicorp/external is strictly prohibited in CI modules."
                                        )
                                    if source_val not in APPROVED_LOCAL_PROVIDER_SOURCES:
                                        raise SafetyViolation(
                                            f"Cloud-Free Violation in '{rel_path}': requires unapproved provider source \"{sub_item.value}\". "
                                            f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDER_SOURCES)}."
                                        )
                        if prov_key not in APPROVED_LOCAL_PROVIDERS:
                            raise SafetyViolation(
                                f"Cloud-Free Violation in '{rel_path}': declares unapproved provider \"{prov_key}\" in required_providers. "
                                f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDERS)}."
                            )
                    elif isinstance(attr, HclBlock):
                        prov_key = attr.block_type.lower()
                        attrs = attr.get_attributes()
                        if "source" in attrs:
                            source_val = str(attrs["source"]).lower().strip('"')
                            if "external" in source_val:
                                raise SafetyViolation(
                                    f"External Provider Violation in '{rel_path}': requires forbidden provider source \"{attrs['source']}\". "
                                    "hashicorp/external is strictly prohibited in CI modules."
                                )
                            if source_val not in APPROVED_LOCAL_PROVIDER_SOURCES:
                                raise SafetyViolation(
                                    f"Cloud-Free Violation in '{rel_path}': requires unapproved provider source \"{attrs['source']}\". "
                                    f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDER_SOURCES)}."
                                )
                        if prov_key not in APPROVED_LOCAL_PROVIDERS:
                            raise SafetyViolation(
                                f"Cloud-Free Violation in '{rel_path}': declares unapproved provider \"{prov_key}\" in required_providers. "
                                f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDERS)}."
                            )

        # 5. Module blocks: module "<name>" { source = "..." }
        elif item.block_type == "module":
            mod_name = item.labels[0] if item.labels else "unnamed_module"
            attrs = item.get_attributes()
            source = attrs.get("source")
            if source is None:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': module \"{mod_name}\" omits required 'source' attribute."
                )
            source_str = str(source).strip()
            if not (source_str.startswith("./") or source_str.startswith("../")):
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': unapproved external module source \"{source_str}\". "
                    "Cloud-free modules may only reference local verified modules."
                )
            discovered_local_modules.append(source_str)

    return discovered_local_modules

def inspect_tf_json_file(json_file: Path, module_dir: Path) -> List[str]:
    """
    Parse and validate a .tf.json configuration file for cloud-free invariant.
    Enforces strict provider allowlisting, provisioner prevention, resource
    containment, and module source verification.
    Returns any local module source paths discovered for recursive validation.
    """
    rel_path = json_file.relative_to(module_dir)
    try:
        content = json_file.read_text(encoding="utf-8")
        data = json.loads(content)
    except Exception as e:
        raise SafetyViolation(f"Malformed or unreadable Terraform JSON file '{rel_path}': {e}")

    if not isinstance(data, dict):
        raise SafetyViolation(f"Terraform JSON file '{rel_path}' must contain a top-level JSON object.")

    discovered_local_modules = []

    # 1. Resources: "resource": { "<type>": { "<name>": { ... } } }
    resource_section = data.get("resource", {})
    if isinstance(resource_section, dict):
        for rtype, instances in resource_section.items():
            rtype_lower = rtype.lower()
            is_local = any(rtype_lower == prefix or rtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not is_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares non-local resource type \"{rtype}\". "
                    "Cloud-free modules are restricted to demonstrably local resources."
                )
            if isinstance(instances, dict):
                for rname, inst_config in instances.items():
                    if isinstance(inst_config, dict) and "provisioner" in inst_config:
                        raise SafetyViolation(
                            f"Provisioner Security Violation in '{rel_path}': resource \"{rtype}.{rname}\" defines provisioner. "
                            "Provisioners (local-exec, remote-exec, file) are strictly forbidden in CI modules."
                        )
    elif isinstance(resource_section, list):
        for entry in resource_section:
            if isinstance(entry, dict):
                for rtype, instances in entry.items():
                    rtype_lower = rtype.lower()
                    is_local = any(rtype_lower == prefix or rtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
                    if not is_local:
                        raise SafetyViolation(
                            f"Cloud-Free Violation in '{rel_path}': declares non-local resource type \"{rtype}\". "
                            "Cloud-free modules are restricted to demonstrably local resources."
                        )
                    if isinstance(instances, dict):
                        for rname, inst_config in instances.items():
                            if isinstance(inst_config, dict) and "provisioner" in inst_config:
                                raise SafetyViolation(
                                    f"Provisioner Security Violation in '{rel_path}': resource \"{rtype}.{rname}\" defines provisioner. "
                                    "Provisioners (local-exec, remote-exec, file) are strictly forbidden in CI modules."
                                )

    # 2. Data sources: "data": { "<type>": { "<name>": { ... } } }
    data_section = data.get("data", {})
    if isinstance(data_section, dict):
        for dtype in data_section.keys():
            dtype_lower = dtype.lower()
            if dtype_lower == "external" or dtype_lower.startswith("external_"):
                raise SafetyViolation(
                    f"External Data Source Violation in '{rel_path}': declares forbidden data source \"{dtype}\". "
                    "data \"external\" allows arbitrary local process execution and is strictly prohibited in CI modules."
                )
            is_cloud = any(dtype_lower.startswith(f"{cloud}_") or dtype_lower == cloud for cloud in KNOWN_CLOUD_PROVIDERS)
            is_allowed_local = any(dtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_DATA_PREFIXES)
            if is_cloud or not is_allowed_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares cloud data source \"{dtype}\". "
                    "Cloud-free modules must not declare cloud data sources."
                )
    elif isinstance(data_section, list):
        for entry in data_section:
            if isinstance(entry, dict):
                for dtype in entry.keys():
                    dtype_lower = dtype.lower()
                    if dtype_lower == "external" or dtype_lower.startswith("external_"):
                        raise SafetyViolation(
                            f"External Data Source Violation in '{rel_path}': declares forbidden data source \"{dtype}\". "
                            "data \"external\" allows arbitrary local process execution and is strictly prohibited in CI modules."
                        )
                    is_cloud = any(dtype_lower.startswith(f"{cloud}_") or dtype_lower == cloud for cloud in KNOWN_CLOUD_PROVIDERS)
                    is_allowed_local = any(dtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_DATA_PREFIXES)
                    if is_cloud or not is_allowed_local:
                        raise SafetyViolation(
                            f"Cloud-Free Violation in '{rel_path}': declares cloud data source \"{dtype}\". "
                            "Cloud-free modules must not declare cloud data sources."
                        )

    # 3. Provider blocks: "provider": { "aws": { ... } } or "provider": [ { "aws": { ... } } ]
    provider_section = data.get("provider", {})
    providers_to_check = []
    if isinstance(provider_section, dict):
        providers_to_check.extend(provider_section.keys())
    elif isinstance(provider_section, list):
        for item in provider_section:
            if isinstance(item, dict):
                providers_to_check.extend(item.keys())

    for prov in providers_to_check:
        if prov.lower() not in APPROVED_LOCAL_PROVIDERS:
            raise SafetyViolation(
                f"Cloud-Free Violation in '{rel_path}': declares unapproved provider \"{prov}\". "
                f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDERS)}."
            )

    # 4. Terraform block: required_providers
    tf_section = data.get("terraform", {})
    tf_entries = tf_section if isinstance(tf_section, list) else [tf_section]
    for tf_entry in tf_entries:
        if isinstance(tf_entry, dict):
            req_provs = tf_entry.get("required_providers", {})
            if isinstance(req_provs, dict):
                for prov_name, prov_spec in req_provs.items():
                    if isinstance(prov_spec, dict):
                        source = str(prov_spec.get("source", "")).lower().strip('"')
                        if "external" in source:
                            raise SafetyViolation(
                                f"External Provider Violation in '{rel_path}': requires forbidden provider source \"{prov_spec.get('source')}\". "
                                "hashicorp/external is strictly prohibited in CI modules."
                            )
                        if source and source not in APPROVED_LOCAL_PROVIDER_SOURCES:
                            raise SafetyViolation(
                                f"Cloud-Free Violation in '{rel_path}': requires unapproved provider source \"{prov_spec.get('source')}\". "
                                f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDER_SOURCES)}."
                            )
                    if prov_name.lower() not in APPROVED_LOCAL_PROVIDERS:
                        raise SafetyViolation(
                            f"Cloud-Free Violation in '{rel_path}': declares unapproved provider \"{prov_name}\" in required_providers. "
                            f"Cloud-free modules are restricted to approved local providers: {sorted(APPROVED_LOCAL_PROVIDERS)}."
                        )

    # 5. Modules: "module": { "vpc": { "source": "..." } }
    module_section = data.get("module", {})
    if isinstance(module_section, dict):
        for mod_name, mod_spec in module_section.items():
            if isinstance(mod_spec, dict):
                source = mod_spec.get("source")
                if not source:
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': module \"{mod_name}\" omits required 'source' attribute."
                    )
                source_str = str(source).strip()
                if not (source_str.startswith("./") or source_str.startswith("../")):
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{rel_path}': unapproved external module source \"{source_str}\". "
                        "Cloud-free modules may only reference local verified modules."
                    )
                discovered_local_modules.append(source_str)

    return discovered_local_modules

def validate_cloud_free_module_files(module_dir: Path, repo_root: Path):
    """
    Validate cloud-free module configuration files (*.tf and *.tf.json),
    including nested submodules and referenced local modules.
    Verifies actual provider requirements, resource types, data sources, and module sources.
    """
    visited_dirs = set()
    dirs_to_visit = [module_dir]
    all_config_files = []

    while dirs_to_visit:
        curr_dir = dirs_to_visit.pop(0).resolve()
        if curr_dir in visited_dirs:
            continue
        visited_dirs.add(curr_dir)

        if not curr_dir.exists() or not curr_dir.is_dir():
            raise SafetyViolation(f"Referenced module directory does not exist: '{curr_dir}'")

        try:
            curr_dir.relative_to(repo_root)
        except ValueError:
            raise SafetyViolation(f"Referenced module directory '{curr_dir}' resolves outside repository root '{repo_root}'")

        ignored_names = {".git", ".terraform", ".venv", "__pycache__", "node_modules"}
        dir_files = []
        for root, dirs, files in os.walk(curr_dir):
            dirs[:] = [d for d in dirs if d not in ignored_names and not d.startswith(".")]
            for file in files:
                if file.endswith(".tf") or file.endswith(".tf.json"):
                    dir_files.append(Path(root) / file)

        if curr_dir == module_dir.resolve() and not dir_files:
            raise SafetyViolation(f"No Terraform configuration files (*.tf, *.tf.json) found in cloud-free module '{module_dir.name}'")

        all_config_files.extend(dir_files)

        for cfg_file in dir_files:
            if cfg_file.name.endswith(".tf.json"):
                local_sources = inspect_tf_json_file(cfg_file, module_dir)
            else:
                local_sources = inspect_tf_hcl_file(cfg_file, module_dir)

            for l_source in local_sources:
                target_path = (cfg_file.parent / l_source).resolve()
                if not target_path.exists() or not target_path.is_dir():
                    raise SafetyViolation(
                        f"Cloud-Free Violation in '{cfg_file.relative_to(module_dir)}': "
                        f"referenced local module path \"{l_source}\" does not exist."
                    )
                if target_path not in visited_dirs:
                    dirs_to_visit.append(target_path)

def validate_module(
    module_path_str: str,
    explicit_mode: Optional[str] = None,
    repo_root: Optional[Path] = None,
) -> List[str]:
    """Main validation orchestration for a module directory."""
    check_credentials_isolation()

    resolved_repo_root = (repo_root or REPO_ROOT).resolve()
    module_dir = Path(module_path_str).resolve()
    if not module_dir.exists() or not module_dir.is_dir():
        raise SafetyViolation(f"Module directory does not exist: {module_path_str}")

    classification, cloud_provider = classify_module(module_dir, explicit_mode, resolved_repo_root)

    # 1. Discover all test files
    test_files = find_all_test_files(module_dir)
    if not test_files:
        raise SafetyViolation(f"Safety Violation: Zero test files (*.tftest.hcl) found in '{module_dir.name}'.")

    print(f"Discovered {len(test_files)} test file(s) in {module_dir.name}:")
    for tf in test_files:
        print(f"  - {tf.relative_to(module_dir)}")

    # 2. Validate configuration files
    if classification == "cloud":
        validate_cloud_module_files(module_dir, cloud_provider, resolved_repo_root)
    else:
        validate_cloud_free_module_files(module_dir, resolved_repo_root)

    # 3. Validate test files (enforcing plan-only execution across all modules)
    for tf in test_files:
        validate_test_file(tf, classification, cloud_provider, module_dir, resolved_repo_root)
        print(f"  [PASS] {tf.relative_to(module_dir)} (validated for {classification})")

    print(f"Pre-flight safety validation SUCCESSFUL for {module_dir.name}.")
    return [str(p) for p in test_files]

def main():
    parser = argparse.ArgumentParser(description="InfraFlow Terraform Pre-Flight Safety Validator")
    parser.add_argument("--module", required=True, help="Path to Terraform module root")
    parser.add_argument("--mode", default=None, choices=["cloud_free", "aws", "azurerm", "google"],
                        help="Optional explicit classification mode")
    parser.add_argument("--repo-root", default=None, help="Optional repository root path override")
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve() if args.repo_root else None

    try:
        validated_files = validate_module(args.module, explicit_mode=args.mode, repo_root=repo_root)
        sys.exit(0)
    except SafetyViolation as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"::error::Unexpected validation error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
