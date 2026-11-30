#!/usr/bin/env python3
"""
InfraFlow Structural Terraform Cloud-Free Safety Validator

Performs strict, per-file and per-run static structural AST validation of Terraform modules
and native test files before any `terraform test` invocation.
Replaces regex matching with an explicit structural tokenizer and AST parser.
Ensures commented-out and quoted text cannot satisfy safety requirements.
"""

import os
import sys
import json
import argparse
from pathlib import Path
from typing import Any, List, Dict, Set, Tuple, Optional

KNOWN_CLOUD_PROVIDERS = {"aws", "azurerm", "azuread", "google", "google-beta", "alicloud", "oci"}
ALLOWED_LOCAL_RESOURCE_PREFIXES = {"terraform_data", "null_resource", "local_", "random_", "time_"}
ALLOWED_LOCAL_DATA_PREFIXES = {"local_", "archive_", "template_", "null_"}

CLOUD_MODULE_MAPPINGS = {
    "examples/aws-reference-module": "aws",
    "examples/azure-reference-module": "azurerm",
    "examples/gcp-reference-module": "google",
}

CLOUD_FREE_MODULES = {
    "examples/cloud-free-module",
    "templates/consumer-repository/terraform",
}

APPROVED_CLOUD_MODULE_NAMES = {
    "aws-reference-module": "aws",
    "azure-reference-module": "azurerm",
    "gcp-reference-module": "google",
}

APPROVED_CLOUD_FREE_MODULE_NAMES = {
    "cloud-free-module",
    "consumer-repository-terraform",
}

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
            # Skip unrecognized stray token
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

        # Parse block body until matching '}'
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
            # Parse inner statements (excluding outer { and })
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

        # Case 3: Other expressions (literals, identifiers, function calls, arithmetic, etc.)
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
        return " ".join(t.value for t in expr_tokens)

def parse_tftest_ast(content: str) -> Tuple[Set[str], List[Tuple[str, str]], List[Dict[str, Any]]]:
    """
    Parse a .tftest.hcl file into structural AST elements:
      - mock_providers: set of mock provider names declared via mock_provider "<name>" {}
      - real_provider_overrides: list of any override_provider or provider blocks
      - runs: list of run block descriptions {name, command, line}
    """
    tokens = tokenize_hcl(content)
    parser = HclParser(tokens)
    items = parser.parse()

    mock_providers = set()
    real_provider_overrides = []
    runs = []

    for item in items:
        if isinstance(item, HclBlock):
            if item.block_type == "mock_provider":
                if item.labels:
                    mock_providers.add(item.labels[0])
            elif item.block_type in ("override_provider", "provider"):
                prov_name = item.labels[0] if item.labels else "unknown"
                real_provider_overrides.append((item.block_type, prov_name))
            elif item.block_type == "run":
                run_name = item.labels[0] if item.labels else "unnamed_run"
                attrs = item.get_attributes()
                cmd_val = attrs.get("command")
                runs.append({
                    "name": run_name,
                    "command": str(cmd_val) if cmd_val is not None else None,
                    "line": item.line,
                })

    return mock_providers, real_provider_overrides, runs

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

def classify_module(module_dir: Path, explicit_mode: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """
    Classify module path into ('cloud', provider_name) or ('cloud_free', None).
    Fails closed: rejects unknown module paths by default.
    """
    if explicit_mode:
        if explicit_mode == "cloud_free":
            return ("cloud_free", None)
        elif explicit_mode in KNOWN_CLOUD_PROVIDERS:
            return ("cloud", explicit_mode)
        else:
            raise SafetyViolation(f"Invalid explicit mode/provider '{explicit_mode}'")

    norm_path = str(module_dir.resolve()).replace("\\", "/")
    base_name = module_dir.name

    # 1. Match full path suffix against registered modules
    for rel_path, provider in CLOUD_MODULE_MAPPINGS.items():
        if norm_path.endswith(rel_path):
            return ("cloud", provider)

    for rel_path in CLOUD_FREE_MODULES:
        if norm_path.endswith(rel_path):
            return ("cloud_free", None)

    # 2. Match basename against approved module names
    if base_name in APPROVED_CLOUD_MODULE_NAMES:
        return ("cloud", APPROVED_CLOUD_MODULE_NAMES[base_name])

    if base_name in APPROVED_CLOUD_FREE_MODULE_NAMES:
        return ("cloud_free", None)

    # Fail closed: reject unknown paths by default
    raise SafetyViolation(
        f"Security Policy Violation: Unrecognized or unapproved module path '{base_name}'. "
        "Platform safety policy rejects unknown module paths by default. "
        "Modules must be registered in the platform catalog or explicitly designated."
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

def validate_cloud_module_file(file_path: Path, required_provider: str, module_dir: Path):
    """Validate a single test file in a cloud module using structural AST."""
    rel_path = file_path.relative_to(module_dir)
    try:
        content = file_path.read_text(encoding="utf-8")
    except Exception as e:
        raise SafetyViolation(f"Could not read test file '{rel_path}': {e}")

    mock_providers, overrides, runs = parse_tftest_ast(content)

    # 1. Independent mock_provider declaration
    if required_provider not in mock_providers:
        raise SafetyViolation(
            f"Per-File Safety Violation: Test file '{rel_path}' does not declare required "
            f"mock_provider \"{required_provider}\". All cloud test files must independently declare mocks."
        )

    # 2. Reject real provider overrides / aliases
    if overrides:
        for override_type, prov in overrides:
            raise SafetyViolation(
                f"Security Violation: Test file '{rel_path}' declares unsafe '{override_type} \"{prov}\"'. "
                "Real provider overrides and unapproved provider blocks are strictly prohibited."
            )

    # 3. Enforce per-run explicit command = plan
    if not runs:
        raise SafetyViolation(
            f"Safety Violation: Test file '{rel_path}' does not contain any 'run' blocks."
        )

    for run in runs:
        cmd = run["command"]
        run_name = run["name"]
        if cmd is None:
            raise SafetyViolation(
                f"Implicit Apply Violation: In '{rel_path}', run \"{run_name}\" omits 'command'. "
                "Terraform defaults omitted command to 'apply'. "
                "All runs in cloud modules must explicitly state 'command = plan'."
            )
        if cmd.lower() != "plan":
            raise SafetyViolation(
                f"Execution Safety Violation: In '{rel_path}', run \"{run_name}\" specifies 'command = {cmd}'. "
                "Non-plan executions are strictly forbidden in cloud modules. Must explicitly specify 'command = plan'."
            )

def inspect_tf_hcl_file(tf_file: Path, module_dir: Path) -> List[str]:
    """
    Parse and validate a .tf HCL configuration file for cloud-free invariant.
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
            is_local = any(rtype == prefix or rtype.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not is_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares non-local resource type \"{rtype}\". "
                    "Cloud-free modules are restricted to demonstrably local resources."
                )

        # 2. Data source declarations: data "<type>" "<name>"
        elif item.block_type == "data":
            if not item.labels:
                raise SafetyViolation(f"Malformed data source declaration in '{rel_path}' at line {item.line}")
            dtype = item.labels[0].lower()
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
            if prov_name in KNOWN_CLOUD_PROVIDERS:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares cloud provider \"{prov_name}\". "
                    "Cloud-free modules must not declare cloud providers."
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
                                    source_val = str(sub_item.value).lower()
                                    for cloud in KNOWN_CLOUD_PROVIDERS:
                                        if f"/{cloud}" in source_val or source_val == cloud:
                                            raise SafetyViolation(
                                                f"Cloud-Free Violation in '{rel_path}': requires cloud provider source \"{sub_item.value}\"."
                                            )
                        if prov_key in KNOWN_CLOUD_PROVIDERS:
                            raise SafetyViolation(
                                f"Cloud-Free Violation in '{rel_path}': declares cloud provider \"{prov_key}\" in required_providers."
                            )
                    elif isinstance(attr, HclBlock):
                        prov_key = attr.block_type.lower()
                        attrs = attr.get_attributes()
                        if "source" in attrs:
                            source_val = str(attrs["source"]).lower()
                            for cloud in KNOWN_CLOUD_PROVIDERS:
                                if f"/{cloud}" in source_val or source_val == cloud:
                                    raise SafetyViolation(
                                        f"Cloud-Free Violation in '{rel_path}': requires cloud provider source \"{attrs['source']}\"."
                                    )
                        if prov_key in KNOWN_CLOUD_PROVIDERS:
                            raise SafetyViolation(
                                f"Cloud-Free Violation in '{rel_path}': declares cloud provider \"{prov_key}\" in required_providers."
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
        for rtype in resource_section.keys():
            rtype_lower = rtype.lower()
            is_local = any(rtype_lower == prefix or rtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
            if not is_local:
                raise SafetyViolation(
                    f"Cloud-Free Violation in '{rel_path}': declares non-local resource type \"{rtype}\". "
                    "Cloud-free modules are restricted to demonstrably local resources."
                )
    elif isinstance(resource_section, list):
        for entry in resource_section:
            if isinstance(entry, dict):
                for rtype in entry.keys():
                    rtype_lower = rtype.lower()
                    is_local = any(rtype_lower == prefix or rtype_lower.startswith(prefix) for prefix in ALLOWED_LOCAL_RESOURCE_PREFIXES)
                    if not is_local:
                        raise SafetyViolation(
                            f"Cloud-Free Violation in '{rel_path}': declares non-local resource type \"{rtype}\". "
                            "Cloud-free modules are restricted to demonstrably local resources."
                        )

    # 2. Data sources: "data": { "<type>": { "<name>": { ... } } }
    data_section = data.get("data", {})
    if isinstance(data_section, dict):
        for dtype in data_section.keys():
            dtype_lower = dtype.lower()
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
        if prov.lower() in KNOWN_CLOUD_PROVIDERS:
            raise SafetyViolation(
                f"Cloud-Free Violation in '{rel_path}': declares cloud provider \"{prov}\". "
                "Cloud-free modules must not declare cloud providers."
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
                        source = prov_spec.get("source", "")
                        source_lower = source.lower()
                        for cloud in KNOWN_CLOUD_PROVIDERS:
                            if f"/{cloud}" in source_lower or source_lower == cloud:
                                raise SafetyViolation(
                                    f"Cloud-Free Violation in '{rel_path}': requires cloud provider source \"{source}\"."
                                )
                    if prov_name.lower() in KNOWN_CLOUD_PROVIDERS:
                        raise SafetyViolation(
                            f"Cloud-Free Violation in '{rel_path}': declares cloud provider \"{prov_name}\" in required_providers."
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

def validate_cloud_free_module_files(module_dir: Path):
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

def validate_module(module_path_str: str, explicit_mode: Optional[str] = None) -> List[str]:
    """Main validation orchestration for a module directory."""
    check_credentials_isolation()

    module_dir = Path(module_path_str).resolve()
    if not module_dir.exists() or not module_dir.is_dir():
        raise SafetyViolation(f"Module directory does not exist: {module_path_str}")

    classification, cloud_provider = classify_module(module_dir, explicit_mode)

    # 1. Discover all test files
    test_files = find_all_test_files(module_dir)
    if not test_files:
        raise SafetyViolation(f"Safety Violation: Zero test files (*.tftest.hcl) found in '{module_dir.name}'.")

    print(f"Discovered {len(test_files)} test file(s) in {module_dir.name}:")
    for tf in test_files:
        print(f"  - {tf.relative_to(module_dir)}")

    # 2. Validate configuration and test files
    if classification == "cloud":
        print(f"Validating cloud module against required mock provider: '{cloud_provider}'...")
        for tf in test_files:
            validate_cloud_module_file(tf, cloud_provider, module_dir)
            print(f"  [PASS] {tf.relative_to(module_dir)} (valid mock_provider, explicit plan runs)")
    else:
        print("Validating cloud-free module (zero cloud providers / local resources only)...")
        validate_cloud_free_module_files(module_dir)
        for tf in test_files:
            try:
                content = tf.read_text(encoding="utf-8")
            except Exception as e:
                raise SafetyViolation(f"Could not read test file '{tf.relative_to(module_dir)}': {e}")

            mock_provs, overrides, runs = parse_tftest_ast(content)
            for mp in mock_provs:
                if mp.lower() in KNOWN_CLOUD_PROVIDERS:
                    raise SafetyViolation(
                        f"Cloud-Free Violation in test file '{tf.name}': declared mock_provider \"{mp}\". "
                        "Cloud-free modules must not require or declare cloud mocks."
                    )
            for override_type, prov in overrides:
                if prov.lower() in KNOWN_CLOUD_PROVIDERS:
                    raise SafetyViolation(
                        f"Cloud-Free Violation in test file '{tf.name}': declared provider \"{prov}\"."
                    )
            print(f"  [PASS] {tf.relative_to(module_dir)} (cloud-free verified)")

    print(f"Pre-flight safety validation SUCCESSFUL for {module_dir.name}.")
    return [str(p) for p in test_files]

def main():
    parser = argparse.ArgumentParser(description="InfraFlow Terraform Pre-Flight Safety Validator")
    parser.add_argument("--module", required=True, help="Path to Terraform module root")
    parser.add_argument("--mode", default=None, choices=["cloud_free", "aws", "azurerm", "google"],
                        help="Optional explicit classification mode for non-standard paths")
    args = parser.parse_args()

    try:
        validated_files = validate_module(args.module, explicit_mode=args.mode)
        sys.exit(0)
    except SafetyViolation as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"::error::Unexpected validation error: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
