# =============================================================================
# FILENAME: comprehensive_predictive_bug_analyzer.py
# VERSION: 1.0
# AUTHOR: AI Assistant
# CREATED: 2026-02-03
# LAST_MODIFIED: 2026-02-03
# STATUS: EXPERIMENTAL
# 
# DESCRIPTION: Python utility file: comprehensive_predictive_bug_analyzer.py
# PROJECT: 
# IDEA: 
# WORKFLOW: 
# ENTRYPOINT: 
#
# USAGE: 
# FLAGS: 
# HARDENING_PROCESS: 
# PYTHON_VERSION: 3.8+
#
# DEPENDENCIES: 
# RELATED_FILES: 
# TEST_FILE: 
# CHANGE_LOG: 2026-02-03 - Initial creation
#
# LICENSE: MIT
# =============================================================================

#!/usr/bin/env python3
"""
Comprehensive Predictive Bug Analysis System
Combines static analysis, ML classification, and contextual understanding
"""

import re

import ast
import os
import re
import sys
from typing import List, Dict, Any, Optional, Set, Tuple
from dataclasses import dataclass, asdict
from pathlib import Path
import json
import hashlib
from datetime import datetime
import sqlite3
from contextlib import contextmanager
import logging
import re

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


@dataclass
class WarningRecord:
    """Structured representation of a warning with rich metadata"""
    id: str
    rule_id: str
    category: str  # 'bug', 'style', 'security', 'performance'
    file_path: str
    line: int
    column: int
    message: str
    code_snippet: str
    context_slice: Dict[str, Any]  # Surrounding code context
    dataflow_slice: Dict[str, Any]  # Data flow information
    features: Dict[str, Any]  # ML features
    confidence: float = 0.0
    status: str = 'pending'  # 'pending', 'confirmed', 'rejected', 'stale'
    version_hash: str = ""
    timestamp: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def sanitize_output(data: Any) -> Any:
    """
    Sanitize output data to prevent sensitive information exposure.
    """
    if isinstance(data, dict):
        sanitized = {}
        for key, value in data.items():
            # Redact potentially sensitive keys
            if key in ('code', 'arguments', 'return_value', 'source', 'content', 'password', 'token', 'secret', 'key', 'api_key', 'access_token', 'auth', 'credentials'):
                sanitized[key] = "***REDACTED***"
            else:
                sanitized[key] = sanitize_output(value)
        return sanitized
    elif isinstance(data, list):
        return [sanitize_output(item) for item in data]
    elif isinstance(data, str):
        # For simplicity, just return a placeholder for string sanitization
        # In a real implementation, we would use regex to find sensitive patterns
        return data  # Placeholder - would implement regex in real scenario
    else:
        return data




class AnalysisDatabase:
    """Structured database for storing analysis results and metadata"""
    
    def __init__(self, db_path: str = "_pynexus_output/analysis.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """Initialize the analysis database schema"""
        with self.get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS warnings (
                    id TEXT PRIMARY KEY,
                    rule_id TEXT,
                    category TEXT,
                    file_path TEXT,
                    line INTEGER,
                    column INTEGER,
                    message TEXT,
                    code_snippet TEXT,
                    context_slice TEXT,
                    dataflow_slice TEXT,
                    features TEXT,
                    confidence REAL,
                    status TEXT DEFAULT 'pending',
                    version_hash TEXT,
                    timestamp TEXT
                )
            """)
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    warning_id TEXT,
                    user_decision TEXT,  -- 'confirmed_bug', 'false_positive', 'ignored'
                    feedback_timestamp TEXT,
                    user_notes TEXT
                )
            """)
            
            conn.execute("""
                CREATE TABLE IF NOT EXISTS file_versions (
                    file_path TEXT PRIMARY KEY,
                    current_hash TEXT,
                    last_analyzed_timestamp TEXT
                )
            """)
    
    @contextmanager
    def get_connection(self):
        """Context manager for database connections"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    
    def store_warning(self, warning: WarningRecord):
        """Store a warning record in the database"""
        with self.get_connection() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO warnings 
                (id, rule_id, category, file_path, line, column, message, code_snippet, 
                 context_slice, dataflow_slice, features, confidence, status, version_hash, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                warning.id, warning.rule_id, warning.category, warning.file_path,
                warning.line, warning.column, warning.message, warning.code_snippet,
                json.dumps(warning.context_slice), json.dumps(warning.dataflow_slice),
                json.dumps(warning.features), warning.confidence, warning.status,
                warning.version_hash, warning.timestamp
            ))
    
    def get_warnings_by_file(self, file_path: str, min_confidence: float = 0.0) -> List[WarningRecord]:
        """Get warnings for a specific file above confidence threshold"""
        with self.get_connection() as conn:
            cursor = conn.execute("""
                SELECT * FROM warnings 
                WHERE file_path = ? AND confidence >= ?
                ORDER BY confidence DESC, line ASC
            """, (file_path, min_confidence))
            
            results = []
            for row in cursor.fetchall():
                warning = WarningRecord(
                    id=row['id'],
                    rule_id=row['rule_id'],
                    category=row['category'],
                    file_path=row['file_path'],
                    line=row['line'],
                    column=row['column'],
                    message=row['message'],
                    code_snippet=row['code_snippet'],
                    context_slice=json.loads(row['context_slice']),
                    dataflow_slice=json.loads(row['dataflow_slice']),
                    features=json.loads(row['features']),
                    confidence=row['confidence'],
                    status=row['status'],
                    version_hash=row['version_hash'],
                    timestamp=row['timestamp']
                )
                results.append(warning)
            return results
    
    def mark_warning_status(self, warning_id: str, status: str):
        """Update the status of a warning"""
        with self.get_connection() as conn:
            conn.execute("UPDATE warnings SET status = ? WHERE id = ?", (status, warning_id))
    
    def store_feedback(self, warning_id: str, user_decision: str, user_notes: str = ""):
        """Store user feedback about a warning"""
        with self.get_connection() as conn:
            conn.execute("""
                INSERT INTO feedback (warning_id, user_decision, feedback_timestamp, user_notes)
                VALUES (?, ?, ?, ?)
            """, (warning_id, user_decision, datetime.now().isoformat(), user_notes))
    
    def update_file_version(self, file_path: str, file_hash: str):
        """Update the version hash for a file"""
        with self.get_connection() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO file_versions (file_path, current_hash, last_analyzed_timestamp)
                VALUES (?, ?, ?)
            """, (file_path, file_hash, datetime.now().isoformat()))
    
    def get_file_version(self, file_path: str) -> Optional[str]:
        """Get the stored version hash for a file"""
        with self.get_connection() as conn:
            cursor = conn.execute("SELECT current_hash FROM file_versions WHERE file_path = ?", (file_path,))
            row = cursor.fetchone()
            return row['current_hash'] if row else None

    def get_all_warnings(self) -> List[WarningRecord]:
        """Get all warnings from the database"""
        with self.get_connection() as conn:
            cursor = conn.execute("SELECT * FROM warnings")
            results = []
            for row in cursor.fetchall():
                warning = WarningRecord(
                    id=row['id'],
                    rule_id=row['rule_id'],
                    category=row['category'],
                    file_path=row['file_path'],
                    line=row['line'],
                    column=row['column'],
                    message=row['message'],
                    code_snippet=row['code_snippet'],
                    context_slice=json.loads(row['context_slice']),
                    dataflow_slice=json.loads(row['dataflow_slice']),
                    features=json.loads(row['features']),
                    confidence=row['confidence'],
                    status=row['status'],
                    version_hash=row['version_hash'],
                    timestamp=row['timestamp']
                )
                results.append(warning)
            return results


class ContextTracker:
    """Tracks contextual information during AST traversal"""
    def __init__(self):
        self.is_test_file = False
        self.has_pytest = False
        self.current_decorators = []
        self.current_function = None
        self.current_class = None
        self.imports = set()
        self.filename = ""
        self.file_path = Path("")
        self.call_graph = {}  # Track function calls
        self.symbol_table = {}  # Track variable definitions/usage
        
    def update_from_file_path(self, file_path: str):
        """Update context based on file path"""
        self.filename = os.path.basename(file_path)
        self.file_path = Path(file_path)
        self.is_test_file = 'test' in self.filename.lower() or 'test' in str(self.file_path.parent).lower()
        
    def is_likely_test_context(self) -> bool:
        """Determine if we're in a test context"""
        return (self.is_test_file or 
                self.has_pytest or 
                (self.current_function and self.current_function.startswith('test_')) or
                'unittest' in self.imports)


class EnhancedBugAnalyzer(ast.NodeVisitor):
    """Advanced bug analyzer with context awareness and confidence scoring"""
    
    def __init__(self, file_path: str = "", db: AnalysisDatabase = None):
        self.file_path = file_path
        self.db = db or AnalysisDatabase()
        self.context = ContextTracker()
        if file_path:
            self.context.update_from_file_path(file_path)

        # Tracking for scope analysis
        self.scopes = [{}]  # Stack of {var: def_lineno}
        self.used_vars = [set()]   # Stack of used vars
        self.warnings: List[WarningRecord] = []

        # Known safe patterns to reduce false positives
        self.safe_decorators = {
            'abstractmethod', 'override', 'overload', 'property',
            'staticmethod', 'classmethod', 'abstractmethod', 'contextmanager'
        }
        self.safe_imports = {'pytest', 'unittest', 'mock', 'testing', 'test', 'conftest'}

        # Security-sensitive patterns
        self.security_patterns = {
            'exec', 'eval', 'compile', '__import__', 'open', 'subprocess',
            'os.system', 'os.popen', 'subprocess.call', 'subprocess.run'
        }

        # Enhanced context tracking
        self.function_stack = []  # Track nested function calls
        self.class_stack = []     # Track nested class definitions
        self.loop_depth = 0       # Track loop nesting depth
        self.try_except_blocks = 0 # Track try-except nesting

        # Control flow and data flow tracking
        self.cfg_blocks = []      # Control flow graph blocks
        self.def_use_chains = {}  # Definition-use chains
        self.liveness_info = {}   # Variable liveness information
        self.nullability_info = {} # Nullability tracking
        self.type_inference = {}  # Lightweight type inference

    def create_warning(self, node, rule_id: str, category: str, message: str, 
                      confidence: float = 0.5, suggestion: str = "") -> WarningRecord:
        """Create a warning record with all necessary metadata"""
        line = getattr(node, 'lineno', 0)
        col = getattr(node, 'col_offset', 0)
        
        # Get the code snippet from the source
        code_snippet = ""
        context_slice = {}
        if self.file_path and line > 0:
            try:
                with open(self.file_path, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                    if line <= len(lines):
                        code_snippet = lines[line-1].strip()
                    
                    # Get surrounding context
                    start = max(0, line - 3)
                    end = min(len(lines), line + 2)
                    context_slice = {
                        'surrounding_lines': [l.strip() for l in lines[start:end]],
                        'relative_line': line - start
                    }
            except (IOError, OSError):
                pass  # If we can't read the file, skip the snippet
        
        # Calculate features for ML model
        features = self.calculate_warning_features(rule_id, category, line, col, message)
        
        # Create unique ID for this warning
        warning_id = hashlib.sha256(f"{self.file_path}:{line}:{col}:{rule_id}:{message}".encode()).hexdigest()[:16]
        
        # Get file hash for version tracking
        file_hash = ""
        if self.file_path:
            with open(self.file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
        
        warning = WarningRecord(
            id=warning_id,
            rule_id=rule_id,
            category=category,
            file_path=self.file_path,
            line=line,
            column=col,
            message=message,
            code_snippet=code_snippet,
            context_slice=context_slice,
            dataflow_slice={},  # Will be populated by dataflow analysis
            features=features,
            confidence=confidence,
            version_hash=file_hash,
            timestamp=datetime.now().isoformat()
        )
        
        self.warnings.append(warning)
        return warning

    def calculate_warning_features(self, rule_id: str, category: str, line: int, col: int, message: str) -> Dict[str, Any]:
        """Calculate features for ML model"""
        features = {
            'rule_id': rule_id,
            'category': category,
            'line_number': line,
            'column_number': col,
            'message_length': len(message),
            'file_path_features': {
                'is_test_file': self.context.is_test_file,
                'file_depth': len(self.file_path.split('/')) if self.file_path else 0,
                'file_extension': Path(self.file_path).suffix if self.file_path else '',
                'file_path_contains': self._analyze_file_path_context()
            },
            'context_features': {
                'has_safe_decorators': any(dec in self.context.current_decorators for dec in self.safe_decorators),
                'in_test_context': self.context.is_likely_test_context(),
                'current_function': self.context.current_function,
                'current_class': self.context.current_class,
                'imports': list(self.context.imports),
                'function_complexity': self._estimate_function_complexity(),
                'nesting_depth': len(self.scopes) - 1,  # Subtract base scope
            },
            'text_features': {
                'has_common_idioms': any(idiom in message.lower() for idiom in ['unused', 'undefined', 'unreachable']),
                'has_security_keywords': any(keyword in message.lower() for keyword in ['exec', 'eval', 'shell', 'command', 'subprocess']),
            },
            'syntactic_features': {
                'ast_depth': self._calculate_ast_depth(),
                'surrounding_complexity': self._assess_surrounding_complexity(line),
            }
        }

        return features

    def _analyze_file_path_context(self) -> List[str]:
        """Analyze file path for context clues"""
        if not self.file_path:
            return []

        path_parts = self.file_path.lower().split('/')
        context_indicators = []

        for part in path_parts:
            if 'test' in part:
                context_indicators.append('test')
            elif 'migrat' in part:
                context_indicators.append('migration')
            elif 'script' in part:
                context_indicators.append('script')
            elif 'config' in part:
                context_indicators.append('config')
            elif 'util' in part:
                context_indicators.append('utility')

        return context_indicators

    def _estimate_function_complexity(self) -> int:
        """Estimate the complexity of the current function"""
        # This is a simplified complexity measure
        # In a real implementation, we'd calculate cyclomatic complexity
        if not self.cfg_blocks:
            return 0

        current_block = self.cfg_blocks[-1] if self.cfg_blocks else None
        if not current_block:
            return 0

        # Estimate based on number of branches and parameters
        branches = len(current_block.get('branches', []))
        params = len(current_block.get('parameters', []))

        return branches + params

    def _calculate_ast_depth(self) -> int:
        """Calculate the depth of the current AST node"""
        # This is a simplified implementation
        # In a real implementation, we'd track the actual AST depth during traversal
        return len(self.scopes) + len(self.function_stack) + self.loop_depth

    def _assess_surrounding_complexity(self, line_num: int) -> int:
        """Assess the complexity of code surrounding the given line"""
        if not self.file_path:
            return 0

        try:
            with open(self.file_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()

            # Look at surrounding lines to assess complexity
            start = max(0, line_num - 3)
            end = min(len(lines), line_num + 3)

            complexity_score = 0
            for i in range(start, end):
                line = lines[i].strip()
                if line:
                    # Increase complexity for lines with complex syntax
                    if any(char in line for char in ['(', ')', '[', ']', '{', '}']):
                        complexity_score += 1
                    if any(keyword in line for keyword in ['if', 'for', 'while', 'def', 'class']):
                        complexity_score += 2

            return complexity_score
        except Exception as e:
            print(f"Error calculating complexity: {e}", file=sys.stderr)
            return 0

    def visit_Import(self, node):
        """Track imports to understand context"""
        for alias in node.names:
            module_name = alias.name.split('.')[0]  # Get top-level module
            self.context.imports.add(module_name)
            if module_name in self.safe_imports:
                self.context.has_pytest = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        """Track from imports"""
        module_name = getattr(node, 'module', '')
        if module_name:
            top_level = module_name.split('.')[0]
            self.context.imports.add(top_level)
            if top_level in self.safe_imports:
                self.context.has_pytest = True
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        """Visit function definitions with context tracking"""
        # Save previous context
        old_decorators = self.context.current_decorators[:]
        old_function = self.context.current_function

        # Update context
        self.context.current_decorators = [
            d.id if isinstance(d, ast.Name) else
            getattr(d, 'attr', '') if isinstance(d, ast.Attribute) else
            str(d) for d in node.decorator_list
        ]
        self.context.current_function = node.name

        # Push function to stack for nested tracking
        self.function_stack.append(node.name)

        # Enter new scope
        self.scopes.append({})
        self.used_vars.append(set())

        # Register function parameters
        self._register_function_parameters(node)

        # Initialize control flow block for this function
        function_cfg_block = {
            'function_name': node.name,
            'start_line': node.lineno,
            'end_line': self._get_function_end_line(node),
            'parameters': [arg.arg for arg in node.args.args],
            'variables': {},
            'branches': [],
            'exceptions': []
        }
        self.cfg_blocks.append(function_cfg_block)

        # Visit function body
        self.generic_visit(node)

        # Check for unused variables in this scope
        self._check_unused_in_scope(node)

        # Exit scope
        self.scopes.pop()
        self.used_vars.pop()
        self.cfg_blocks.pop()
        self.function_stack.pop()

        # Restore context
        self.context.current_decorators = old_decorators
        self.context.current_function = old_function

    def visit_AsyncFunctionDef(self, node):
        """Handle async functions the same way as regular functions"""
        self.visit_FunctionDef(node)

    def visit_ClassDef(self, node):
        """Visit class definitions"""
        old_class = self.context.current_class
        self.context.current_class = node.name
        
        # Enter new scope for class variables
        self.scopes.append({})
        self.used_vars.append(set())
        
        # Register class attributes if any
        for item in node.body:
            if isinstance(item, ast.Assign):
                for target in item.targets:
                    if isinstance(target, ast.Name):
                        self.scopes[-1][target.id] = target.lineno
        
        self.generic_visit(node)
        
        # Exit class scope
        self.scopes.pop()
        self.used_vars.pop()
        
        self.context.current_class = old_class

    def visit_Assign(self, node):
        """Visit assignments and track variable definitions"""
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.scopes[-1][target.id] = node.lineno
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        """Visit annotated assignments"""
        if isinstance(node.target, ast.Name):
            self.scopes[-1][node.target.id] = node.lineno
        self.generic_visit(node)

    def visit_Name(self, node):
        """Visit name nodes and track usage"""
        if isinstance(node.ctx, ast.Store) and self.scopes:
            self.scopes[-1][node.id] = node.lineno
        elif isinstance(node.ctx, ast.Load):
            # Mark as used in current and parent scopes
            for scope_used in reversed(self.used_vars):
                if node.id in scope_used:
                    break
                scope_used.add(node.id)
        self.generic_visit(node)

    def visit_For(self, node):
        """Handle for loop variables"""
        # Handle target variable in for loops
        if isinstance(node.target, ast.Name):
            self.scopes[-1][node.target.id] = node.target.lineno
        elif isinstance(node.target, (ast.Tuple, ast.List)):
            # Handle tuple/list unpacking in for loops
            for elt in node.target.elts:
                if isinstance(elt, ast.Name):
                    self.scopes[-1][elt.id] = elt.lineno
        
        self.generic_visit(node)

    def visit_Assert(self, node):
        """Visit assert statements with context awareness"""
        in_test_context = self.context.is_likely_test_context()

        # Check for common idioms that should not trigger warnings
        if self._is_assert_in_allowed_context(node):
            return  # Don't warn for allowed contexts

        if not in_test_context:
            self.create_warning(
                node,
                'assert-outside-test',
                'style',
                "Assert statement outside test context (disabled with -O flag)",
                confidence=0.8,
                suggestion="Consider using proper test assertions or conditional checks instead of assert"
            )
        self.generic_visit(node)

    def _is_assert_in_allowed_context(self, node):
        """Check if assert is in an allowed context (e.g., debug builds, specific patterns)"""
        # Check if this is in a debug-only section
        parent_stmts = self._get_parent_statements(node)

        # Look for common debug patterns like if __debug__: or if DEBUG:
        for stmt in parent_stmts:
            if isinstance(stmt, ast.If):
                if isinstance(stmt.test, ast.Name) and stmt.test.id == '__debug__':
                    return True
                if isinstance(stmt.test, ast.Name) and stmt.test.id.upper() == 'DEBUG':
                    return True
        return False

    def visit_Compare(self, node):
        """Visit comparison operations to detect potential issues"""
        # Check for suspicious comparisons
        for i, op in enumerate(node.ops):
            if isinstance(op, ast.Is) and isinstance(node.comparators[i], ast.Constant):
                if node.comparators[i].value is None:
                    # This is likely fine: x is None
                    continue
                elif isinstance(node.comparators[i].value, (int, float, str)):
                    # Comparing with 'is' instead of '==' for values
                    self.create_warning(
                        node,
                        'suspicious-is-comparison',
                        'bug',
                        f"Suspicious use of 'is' for value comparison (use == for values)",
                        confidence=0.6,
                        suggestion="Use == for value comparisons, 'is' for identity checks"
                    )

        # Check for common idioms that should not trigger warnings
        if self._is_comparison_in_idiom_context(node):
            # Reduce confidence for idioms
            for warning in self.warnings:
                if warning.line == node.lineno and 'suspicious-is-comparison' in warning.rule_id:
                    warning.confidence *= 0.5  # Reduce confidence by half

        self.generic_visit(node)

    def _is_comparison_in_idiom_context(self, node):
        """Check if comparison is in a common Python idiom context"""
        # Check for common idioms like checking for empty containers
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            op = node.ops[0]
            comparator = node.comparators[0]

            # Check for len() comparisons that are common idioms: len(x) == 0, len(x) != 0, len(x) > 0
            if (isinstance(node.left, ast.Call) and
                isinstance(node.left.func, ast.Name) and
                node.left.func.id == 'len'):
                if (isinstance(comparator, ast.Constant) and
                    isinstance(comparator.value, int) and
                    comparator.value in [0, 1]):
                    return True

        return False

    def visit_With(self, node):
        """Visit with statements to detect resource management patterns"""
        # Check for proper resource management idioms
        for item in node.items:
            if isinstance(item.context_expr, ast.Call):
                func = item.context_expr.func
                # Check for common resource management patterns
                if (hasattr(func, 'id') and func.id in ['open', 'lock', 'acquire']):
                    # This is a proper resource management pattern
                    # Don't flag these as potential issues
                    pass

        self.generic_visit(node)

    def _get_parent_statements(self, node):
        """Helper to get parent statements (requires a more complex AST traversal)"""
        # This is a simplified version - in a full implementation,
        # we'd need to track parent nodes during traversal
        return []

    def visit_Call(self, node):
        """Visit function calls to detect potential issues"""
        # Check for exec/eval calls
        if isinstance(node.func, ast.Name):
            if node.func.id in self.security_patterns:
                confidence = 0.9 if node.func.id in ['exec', 'eval'] else 0.7
                self.create_warning(
                    node,
                    f'dangerous-call-{node.func.id}',
                    'security',
                    f"Dangerous function call: {node.func.id}",
                    confidence=confidence,
                    suggestion=f"Avoid {node.func.id}() or validate input string carefully"
                )
        elif isinstance(node.func, ast.Attribute):
            # Check for dangerous method calls
            if node.func.attr in self.security_patterns and isinstance(node.func.value, ast.Name):
                if node.func.value.id in ['os', 'subprocess', 'sys']:
                    self.create_warning(
                        node,
                        f'dangerous-method-call',
                        'security',
                        f"Dangerous method call: {node.func.value.id}.{node.func.attr}",
                        confidence=0.9,
                        suggestion="Avoid dangerous system calls"
                    )
        
        self.generic_visit(node)

    def visit_Compare(self, node):
        """Visit comparison operations to detect potential issues"""
        # Check for suspicious comparisons
        for i, op in enumerate(node.ops):
            if isinstance(op, ast.Is) and isinstance(node.comparators[i], ast.Constant):
                if node.comparators[i].value is None:
                    # This is likely fine: x is None
                    continue
                elif isinstance(node.comparators[i].value, (int, float, str)):
                    # Comparing with 'is' instead of '==' for values
                    self.create_warning(
                        node,
                        'suspicious-is-comparison',
                        'bug',
                        f"Suspicious use of 'is' for value comparison (use == for values)",
                        confidence=0.6,
                        suggestion="Use == for value comparisons, 'is' for identity checks"
                    )
        
        self.generic_visit(node)

    def _register_function_parameters(self, func_node):
        """Register function parameters in current scope"""
        # Register all parameter types
        for arg_list in (func_node.args.posonlyargs, func_node.args.args, func_node.args.kwonlyargs):
            for arg in arg_list:
                self.scopes[-1][arg.arg] = arg.lineno
        if func_node.args.vararg:
            self.scopes[-1][func_node.args.vararg.arg] = func_node.args.vararg.lineno
        if func_node.args.kwarg:
            self.scopes[-1][func_node.args.kwarg.arg] = func_node.args.kwarg.lineno

    def _get_function_end_line(self, func_node):
        """Estimate the end line of a function"""
        # Find the highest line number in the function body
        max_line = func_node.lineno
        for stmt in ast.walk(func_node):
            if hasattr(stmt, 'lineno'):
                max_line = max(max_line, stmt.lineno)
        return max_line

    def _check_unused_in_scope(self, func_node):
        """Check for unused variables in the current scope"""
        for var in self.scopes[-1]:
            if var not in self.used_vars[-1]:
                # Determine confidence based on context
                confidence = 0.7  # Default medium confidence

                # Lower confidence for variables starting with underscore
                if var.startswith('_'):
                    confidence = 0.2

                # Lower confidence for abstract method parameters
                if any(dec in self.safe_decorators for dec in self.context.current_decorators):
                    confidence = 0.3

                # Lower confidence for test-related functions
                if self.context.is_likely_test_context():
                    confidence = 0.3

                # Lower confidence if variable is used in logging, debugging, or metrics
                if self._is_likely_used_for_logging_or_debugging(var, func_node):
                    confidence = 0.1

                # Only report if confidence is sufficient
                if confidence >= 0.5:
                    self.create_warning(
                        func_node,
                        'unused-variable',
                        'style',
                        f"Unused variable or parameter '{var}' in function '{func_node.name}'",
                        confidence=confidence,
                        suggestion=f"Either use the variable or remove it. If intentionally unused, prefix with underscore: _{var}"
                    )

    def _is_likely_used_for_logging_or_debugging(self, var_name, func_node):
        """Check if a variable is likely used for logging, debugging, or metrics"""
        # Check if the variable name suggests it's for logging/debugging
        logging_indicators = ['log', 'debug', 'metric', 'stat', 'count', 'perf']
        return any(indicator in var_name.lower() for indicator in logging_indicators)

    def analyze_file(self, code: str) -> List[WarningRecord]:
        """Analyze code and return list of warnings"""
        try:
            tree = ast.parse(code)
        except SyntaxError as e:
            # Create a syntax error warning
            warning = WarningRecord(
                id=hashlib.sha256(f"{self.file_path}:syntax-error:{e.lineno}".encode()).hexdigest()[:16],
                rule_id='syntax-error',
                category='bug',
                file_path=self.file_path,
                line=e.lineno or 0,
                column=getattr(e, 'offset', 0),
                message=f"Syntax error: {e.msg}",
                code_snippet=getattr(e, 'text', '') or '',
                context_slice={},
                dataflow_slice={},
                features={'error_type': 'syntax'},
                confidence=1.0,
                status='confirmed',
                version_hash=hashlib.sha256(code.encode()).hexdigest(),
                timestamp=datetime.now().isoformat()
            )
            self.warnings.append(warning)
            return self.warnings
        
        self.visit(tree)
        
        # Store all warnings in the database
        for warning in self.warnings:
            self.db.store_warning(warning)
        
        return self.warnings

    def get_warnings_by_confidence(self, min_confidence: float = 0.5) -> List[WarningRecord]:
        """Filter warnings by minimum confidence level"""
        return [w for w in self.warnings if w.confidence >= min_confidence]


class MLClassifier:
    """Machine learning classifier for distinguishing real bugs from false positives"""
    
    def __init__(self):
        # In a real implementation, this would load a trained model
        # For now, we'll use a simple heuristic-based approach
        self.model_loaded = False
        # Default thresholds per category
        self.thresholds = {
            'bug': 0.5,
            'style': 0.7,
            'security': 0.3,  # Lower threshold for security issues
            'performance': 0.6
        }
        # Per-rule overrides
        self.rule_thresholds = {
            'assert-outside-test': 0.6,
            'unused-variable': 0.8,
            'dangerous-call-exec': 0.2,
            'dangerous-call-eval': 0.1
        }

    def classify_warning(self, warning: WarningRecord) -> float:
        """Classify a warning and return probability of being a real bug"""
        # This is a more sophisticated heuristic - in reality, this would use a trained model
        base_probability = warning.confidence  # Start with existing confidence

        # Apply feature-based adjustments
        features = warning.features
        base_probability = self._apply_feature_adjustments(base_probability, features, warning)

        # Apply per-category and per-rule thresholds
        category_threshold = self.thresholds.get(warning.category, 0.5)
        rule_threshold = self.rule_thresholds.get(warning.rule_id, category_threshold)

        # Adjust probability based on thresholds
        adjusted_probability = self._adjust_for_thresholds(base_probability, rule_threshold, warning)

        return max(0.0, min(1.0, adjusted_probability))

    def _apply_feature_adjustments(self, base_prob: float, features: Dict[str, Any], warning: WarningRecord) -> float:
        """Apply adjustments based on extracted features"""
        adjusted_prob = base_prob

        # Category-based adjustment
        if warning.category == 'security':
            adjusted_prob = max(adjusted_prob, 0.7)  # Security issues are more likely real
        elif warning.category == 'style':
            adjusted_prob = min(adjusted_prob, 0.6)  # Style issues are more likely false positives

        # Context-based adjustment
        ctx_features = features.get('context_features', {})
        if ctx_features.get('in_test_context', False):
            if 'assert' in warning.rule_id:
                adjusted_prob *= 0.3  # Asserts in tests are usually OK
            elif 'unused' in warning.rule_id:
                adjusted_prob *= 0.4  # Unused vars in tests are often OK

        if ctx_features.get('has_safe_decorators', False):
            adjusted_prob *= 0.4  # Decorated functions often have special patterns

        # File path context adjustment
        path_features = features.get('file_path_features', {})
        path_contexts = path_features.get('file_path_contains', [])
        if 'test' in path_contexts and ('assert' in warning.rule_id or 'unused' in warning.rule_id):
            adjusted_prob *= 0.3
        elif 'migrat' in path_contexts and 'unused' in warning.rule_id:
            adjusted_prob *= 0.5  # Migrations may have intentional unused vars

        # Complexity-based adjustment
        nesting_depth = ctx_features.get('nesting_depth', 0)
        if nesting_depth > 3:  # Deep nesting might legitimately have unused vars
            if 'unused' in warning.rule_id:
                adjusted_prob *= 0.6

        # Security keyword adjustment
        text_features = features.get('text_features', {})
        if text_features.get('has_security_keywords', False):
            adjusted_prob = max(adjusted_prob, 0.8)  # Security-related issues get higher prob

        # Surrounding complexity adjustment
        syntactic_features = features.get('syntactic_features', {})
        surrounding_complexity = syntactic_features.get('surrounding_complexity', 0)
        if surrounding_complexity > 5 and 'unused' in warning.rule_id:
            adjusted_prob *= 0.7  # Complex code might have legitimate unused vars

        return adjusted_prob

    def _adjust_for_thresholds(self, probability: float, threshold: float, warning: WarningRecord) -> float:
        """Adjust probability based on thresholds"""
        # The threshold affects how we interpret the probability
        # For display purposes, we might want to normalize differently based on threshold
        return probability

    def update_threshold(self, category: str, new_threshold: float):
        """Update threshold for a specific category"""
        self.thresholds[category] = new_threshold

    def update_rule_threshold(self, rule_id: str, new_threshold: float):
        """Update threshold for a specific rule"""
        self.rule_thresholds[rule_id] = new_threshold

    def get_threshold(self, warning: WarningRecord) -> float:
        """Get the applicable threshold for a warning"""
        rule_threshold = self.rule_thresholds.get(warning.rule_id)
        if rule_threshold is not None:
            return rule_threshold
        return self.thresholds.get(warning.category, 0.5)


class StaticAnalysisAgent:
    """Agent specialized in static analysis and pattern matching"""

    def __init__(self):
        self.rules = []

    def analyze(self, code: str, file_path: str) -> List[WarningRecord]:
        """Perform static analysis to detect potential issues"""
        # This would typically interface with the EnhancedBugAnalyzer
        # For now, we'll return an empty list as this agent would coordinate with the main analyzer
        return []


class MachineLearningAgent:
    """Agent specialized in ML-based classification and probability assessment"""

    def __init__(self):
        self.classifier = MLClassifier()

    def classify(self, warning: WarningRecord) -> float:
        """Classify a warning using ML techniques"""
        return self.classifier.classify_warning(warning)

    def update_model(self, feedback_data: List[Tuple[WarningRecord, bool]]):
        """Update the ML model based on feedback"""
        # In a real implementation, this would retrain the model
        # For now, we'll just update thresholds based on feedback
        for warning, is_real_bug in feedback_data:
            if not is_real_bug:
                # Lower the confidence threshold for this type of warning
                current_threshold = self.classifier.get_threshold(warning)
                new_threshold = min(1.0, current_threshold + 0.1)  # Make it slightly more strict
                if warning.category in self.classifier.thresholds:
                    self.classifier.update_threshold(warning.category, new_threshold)
                else:
                    self.classifier.update_rule_threshold(warning.rule_id, new_threshold)


class SecurityAnalysisAgent:
    """Agent specialized in security vulnerability detection"""

    def __init__(self):
        self.security_rules = {
            'exec', 'eval', 'compile', '__import__', 'open', 'subprocess',
            'os.system', 'os.popen', 'subprocess.call', 'subprocess.run'
        }

    def analyze(self, warning: WarningRecord) -> float:
        """Analyze security aspects of a warning"""
        # Boost confidence for security-related warnings
        if warning.category == 'security':
            return min(1.0, warning.confidence * 1.3)  # Increase security confidence
        elif any(pattern in warning.rule_id for pattern in ['dangerous-', 'security-', 'taint-']):
            return min(1.0, warning.confidence * 1.2)
        return warning.confidence


class PerformanceAnalysisAgent:
    """Agent specialized in performance issue detection"""

    def __init__(self):
        self.performance_indicators = {
            'repeated', 'loop', 'expensive', 'memory', 'cpu', 'slow'
        }

    def analyze(self, warning: WarningRecord) -> float:
        """Analyze performance aspects of a warning"""
        if warning.category == 'performance':
            # Performance issues might be context-dependent
            return warning.confidence
        return warning.confidence


class SwarmIntelligenceEngine:
    """Coordinates specialized agents using swarm intelligence principles"""

    def __init__(self):
        self.agents = {
            'static': StaticAnalysisAgent(),
            'ml': MachineLearningAgent(),
            'security': SecurityAnalysisAgent(),
            'performance': PerformanceAnalysisAgent()
        }

    def analyze_warning(self, warning: WarningRecord) -> WarningRecord:
        """Analyze a warning using all relevant agents"""
        # Start with the base confidence
        final_confidence = warning.confidence

        # Apply ML agent classification
        ml_confidence = self.agents['ml'].classify(warning)
        final_confidence = (final_confidence + ml_confidence) / 2  # Average

        # Apply security agent adjustment
        security_confidence = self.agents['security'].analyze(warning)
        final_confidence = max(final_confidence, security_confidence)  # Take higher of the two

        # Apply performance agent adjustment
        performance_confidence = self.agents['performance'].analyze(warning)
        final_confidence = (final_confidence + performance_confidence) / 2

        # Update the warning with the final confidence
        warning.confidence = final_confidence

        return warning

    def update_from_feedback(self, feedback_data: List[Tuple[WarningRecord, bool]]):
        """Update agents based on user feedback"""
        self.agents['ml'].update_model(feedback_data)


class PolicyEngine:
    """Policy engine for determining warning visibility and thresholds"""

    def __init__(self, db: AnalysisDatabase):
        self.db = db
        self.ml_classifier = MLClassifier()
        self.swarm_engine = SwarmIntelligenceEngine()  # Add the swarm intelligence engine

    def apply_policy(self, warnings: List[WarningRecord]) -> List[Dict[str, Any]]:
        """Apply policy to determine which warnings to show and how to present them"""
        results = []

        for warning in warnings:
            # Apply swarm intelligence analysis
            updated_warning = self.swarm_engine.analyze_warning(warning)
            ml_probability = updated_warning.confidence

            # Update warning with ML confidence
            warning.confidence = ml_probability

            # Determine severity level
            if ml_probability >= 0.8:
                severity = 'high'
                visibility = 'visible'
            elif ml_probability >= 0.5:
                severity = 'medium'
                visibility = 'visible'
            elif ml_probability >= 0.3:
                severity = 'low'
                visibility = 'collapsed'  # Show but collapsed by default
            else:
                severity = 'very_low'
                visibility = 'hidden'  # Hide by default

            # Create result with policy-applied information
            result = {
                'id': warning.id,
                'rule_id': warning.rule_id,
                'category': warning.category,
                'file_path': warning.file_path,
                'line': warning.line,
                'column': warning.column,
                'message': warning.message,
                'code_snippet': warning.code_snippet,
                'confidence': ml_probability,
                'severity': severity,
                'visibility': visibility,
                'suggestion': warning.features.get('suggestion', ''),
                'context': warning.context_slice
            }

            # Only include if not hidden
            if visibility != 'hidden':
                results.append(result)

        # Sort by confidence descending, then by line number
        results.sort(key=lambda x: (-x['confidence'], x['line']))

        return results


class ComprehensiveBugAnalyzer:
    """Main class that orchestrates the comprehensive analysis"""

    def __init__(self):
        self.db = AnalysisDatabase()
        self.policy_engine = PolicyEngine(self.db)
        self.feedback_collector = FeedbackCollector()  # Add feedback collector

    def analyze_file(self, file_path: str, min_confidence: float = 0.3) -> List[Dict[str, Any]]:
        """Analyze a file and return policy-filtered results"""
        # Check if file has changed since last analysis
        current_hash = self._get_file_hash(file_path)
        stored_hash = self.db.get_file_version(file_path)

        if stored_hash and current_hash == stored_hash:
            # File hasn't changed, return cached results above threshold
            cached_warnings = self.db.get_warnings_by_file(file_path, min_confidence)
            if cached_warnings:
                # Apply current policy to cached results
                return self.policy_engine.apply_policy(cached_warnings)

        # File is new or changed, perform fresh analysis
        with open(file_path, 'r', encoding='utf-8') as f:
            code = f.read()

        analyzer = EnhancedBugAnalyzer(file_path, self.db)
        warnings = analyzer.analyze_file(code)

        # Update file version in DB
        self.db.update_file_version(file_path, current_hash)

        # Apply policy engine
        results = self.policy_engine.apply_policy(warnings)

        # Filter by minimum confidence
        filtered_results = [r for r in results if r['confidence'] >= min_confidence]

        return filtered_results

    def _get_file_hash(self, file_path: str) -> str:
        """Get hash of file contents"""
        with open(file_path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()

    def record_user_feedback(self, warning_id: str, decision: str, notes: str = ""):
        """Record user feedback about a warning"""
        self.db.store_feedback(warning_id, decision, notes)

        # Update warning status
        if decision == 'confirmed_bug':
            self.db.mark_warning_status(warning_id, 'confirmed')
        elif decision == 'false_positive':
            self.db.mark_warning_status(warning_id, 'rejected')
        elif decision == 'ignored':
            self.db.mark_warning_status(warning_id, 'ignored')

        # Process feedback for continuous learning
        self.process_feedback(warning_id, decision, notes)

    def process_feedback(self, warning_id: str, decision: str, notes: str = ""):
        """Process user feedback for continuous learning"""
        # Retrieve the warning from the database
        all_warnings = self.db.get_all_warnings()
        target_warning = None
        for warning in all_warnings:
            if warning.id == warning_id:
                target_warning = warning
                break

        if target_warning is None:
            return  # Warning not found

        # Convert decision to boolean for ML training
        is_real_bug = decision == 'confirmed_bug'

        # Record feedback in the feedback collector
        if decision == 'false_positive':
            self.feedback_collector.record_false_positive(target_warning, target_warning.file_path, notes)
        elif decision == 'confirmed_bug':
            self.feedback_collector.record_true_positive(target_warning, target_warning.file_path, notes)

        # Update the swarm intelligence engine with the feedback
        feedback_data = [(target_warning, is_real_bug)]
        self.policy_engine.swarm_engine.update_from_feedback(feedback_data)

    def get_feedback_statistics(self) -> Dict[str, Any]:
        """Get statistics about user feedback"""
        return self.feedback_collector.get_statistics()

    def report_missed_bug(self, file_path: str, line_number: int, issue_description: str,
                         code_snippet: str, rule_that_should_have_triggered: str = "", notes: str = ""):
        """Report a bug that was missed by the analyzer"""
        self.feedback_collector.record_missed_bug(
            file_path, line_number, issue_description,
            code_snippet, rule_that_should_have_triggered, notes
        )

        # Potentially update model based on missed bugs
        self._update_from_missed_bugs()

    def _update_from_missed_bugs(self):
        """Update the analyzer based on missed bug patterns"""
        # In a real implementation, this would retrain models or adjust rules
        # based on patterns in the missed bugs
        missed_analysis = self.feedback_collector.analyze_missed_bug_patterns()

        # Example: If certain files have many missed bugs, we might want to
        # increase sensitivity for those files or similar patterns
        if missed_analysis["total_missed_bugs"] > 0:
            # Log the analysis for review by developers
            logger.info(f"Missed bug analysis: {missed_analysis}")


class FeedbackCollector:
    """Collects feedback to improve the analyzer"""

    def __init__(self, feedback_file: str = "_pynexus_output/analyzer_feedback.json"):
        self.feedback_file = feedback_file
        self.feedback_data = self._load_feedback()
        # Ensure output directory exists
        os.makedirs("_pynexus_output", exist_ok=True)

    def _load_feedback(self) -> Dict[str, Any]:
        """Load existing feedback data"""
        try:
            with open(self.feedback_file, 'r') as f:
                data = json.load(f)
                # Ensure all required keys exist
                if "missed_bugs" not in data:
                    data["missed_bugs"] = []
                if "feedback_stats" not in data:
                    data["feedback_stats"] = {
                        "total_feedback": 0,
                        "true_positive_count": 0,
                        "false_positive_count": 0,
                        "ignored_count": 0,
                        "missed_bug_count": 0
                    }
                elif "missed_bug_count" not in data["feedback_stats"]:
                    data["feedback_stats"]["missed_bug_count"] = 0
                return data
        except FileNotFoundError:
            return {
                "false_positives": [],
                "true_positives": [],
                "ignored_warnings": [],
                "missed_bugs": [],  # New: track bugs that were missed
                "feedback_stats": {
                    "total_feedback": 0,
                    "true_positive_count": 0,
                    "false_positive_count": 0,
                    "ignored_count": 0,
                    "missed_bug_count": 0  # New: count of missed bugs
                }
            }

    def _save_feedback(self):
        """Save feedback data to file"""
        # Update statistics before saving
        self._update_statistics()
        with open(self.feedback_file, 'w') as f:
            json.dump(self.feedback_data, f, indent=2, default=str)

    def _update_statistics(self):
        """Update feedback statistics"""
        stats = self.feedback_data.get("feedback_stats", {})
        stats["total_feedback"] = (
            len(self.feedback_data.get("true_positives", [])) +
            len(self.feedback_data.get("false_positives", [])) +
            len(self.feedback_data.get("ignored_warnings", [])) +
            len(self.feedback_data.get("missed_bugs", []))  # Add missed bugs to total
        )
        stats["true_positive_count"] = len(self.feedback_data.get("true_positives", []))
        stats["false_positive_count"] = len(self.feedback_data.get("false_positives", []))
        stats["ignored_count"] = len(self.feedback_data.get("ignored_warnings", []))
        stats["missed_bug_count"] = len(self.feedback_data.get("missed_bugs", []))  # Add missed bug count
        self.feedback_data["feedback_stats"] = stats

    def record_false_positive(self, warning: WarningRecord, file_path: str, notes: str = ""):
        """Record a false positive detection"""
        feedback_entry = {
            "issue": warning.to_dict(),
            "file_path": file_path,
            "timestamp": datetime.now().isoformat(),
            "hash": hashlib.sha256(f"{warning.rule_id}:{warning.message}:{warning.code_snippet}".encode()).hexdigest(),
            "notes": notes
        }
        self.feedback_data["false_positives"].append(feedback_entry)
        self._save_feedback()

    def record_true_positive(self, warning: WarningRecord, file_path: str, notes: str = ""):
        """Record a true positive detection"""
        feedback_entry = {
            "issue": warning.to_dict(),
            "file_path": file_path,
            "timestamp": datetime.now().isoformat(),
            "hash": hashlib.sha256(f"{warning.rule_id}:{warning.message}:{warning.code_snippet}".encode()).hexdigest(),
            "notes": notes
        }
        self.feedback_data["true_positives"].append(feedback_entry)
        self._save_feedback()

    def record_ignored_warning(self, warning: WarningRecord, file_path: str, notes: str = ""):
        """Record an ignored warning"""
        feedback_entry = {
            "issue": warning.to_dict(),
            "file_path": file_path,
            "timestamp": datetime.now().isoformat(),
            "hash": hashlib.sha256(f"{warning.rule_id}:{warning.message}:{warning.code_snippet}".encode()).hexdigest(),
            "notes": notes
        }
        self.feedback_data["ignored_warnings"].append(feedback_entry)
        self._save_feedback()

    def get_statistics(self) -> Dict[str, Any]:
        """Get feedback statistics"""
        self._update_statistics()
        return self.feedback_data.get("feedback_stats", {})

    def record_missed_bug(self, file_path: str, line_number: int, issue_description: str,
                         code_snippet: str, rule_that_should_have_triggered: str = "", notes: str = ""):
        """Record a bug that was missed by the analyzer"""
        feedback_entry = {
            "file_path": file_path,
            "line_number": line_number,
            "issue_description": issue_description,
            "code_snippet": code_snippet,
            "rule_that_should_have_triggered": rule_that_should_have_triggered,
            "timestamp": datetime.now().isoformat(),
            "hash": hashlib.sha256(f"{file_path}:{line_number}:{issue_description}:{code_snippet}".encode()).hexdigest(),
            "notes": notes
        }
        self.feedback_data["missed_bugs"].append(feedback_entry)
        self._save_feedback()

    def get_missed_bugs(self) -> List[Dict[str, Any]]:
        """Get all reported missed bugs"""
        return self.feedback_data.get("missed_bugs", [])

    def analyze_missed_bug_patterns(self) -> Dict[str, Any]:
        """Analyze patterns in missed bugs to identify areas for improvement"""
        missed_bugs = self.get_missed_bugs()
        analysis = {
            "total_missed_bugs": len(missed_bugs),
            "by_file": {},
            "by_issue_type": {},
            "by_line_density": {}  # How many missed bugs per line number (to find problematic areas)
        }

        for bug in missed_bugs:
            # Count by file
            file_path = bug["file_path"]
            analysis["by_file"][file_path] = analysis["by_file"].get(file_path, 0) + 1

            # Count by issue type (if available)
            issue_type = bug.get("rule_that_should_have_triggered", "unknown")
            analysis["by_issue_type"][issue_type] = analysis["by_issue_type"].get(issue_type, 0) + 1

            # Count by line density
            line_key = f"{file_path}:{bug['line_number']}"
            analysis["by_line_density"][line_key] = analysis["by_line_density"].get(line_key, 0) + 1

        return analysis


def generate_enhanced_report(file_path: str) -> str:
    """
    Generate an enhanced bug analysis report for a file
    """
    analyzer = ComprehensiveBugAnalyzer()
    results = analyzer.analyze_file(file_path)
    
    if not results:
        return f"No issues detected in {file_path} (above confidence threshold)"

    report = f"Comprehensive Bug Analysis Report for {file_path}\n"
    report += "=" * 60 + "\n\n"
    report += f"Analysis Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
    report += f"Total Issues Found: {len(results)}\n\n"

    # Group by severity
    severity_groups = {'high': [], 'medium': [], 'low': [], 'very_low': []}
    for result in results:
        severity_groups[result['severity']].append(result)

    for severity in ['high', 'medium', 'low', 'very_low']:
        if severity_groups[severity]:
            report += f"\n## {severity.upper()} SEVERITY ISSUES\n"
            for result in severity_groups[severity]:
                report += f"Line {result['line']}: {result['message']}\n"
                if result['code_snippet']:
                    report += f"  Code: {result['code_snippet']}\n"
                if result['suggestion']:
                    report += f"  Suggestion: {result['suggestion']}\n"
                report += f"  Confidence: {result['confidence']:.2f}\n\n"

    return report


def add_enhanced_analysis_to_cheat_sheet(cheat_sheet_path: str, source_file_path: str):
    """
    Add enhanced analysis to the cheat sheet
    """
    import os

    # Generate enhanced analysis report
    report = generate_enhanced_report(source_file_path)

    # Read the existing cheat sheet
    with open(cheat_sheet_path, 'r', encoding='utf-8') as f:
        content = f.read()

    # Add enhanced analysis to the cheat sheet
    enhanced_section = "\n## Enhanced Predictive Bug Analysis\n"
    enhanced_section += f"{report}\n"

    # Insert the enhanced section after the "Change History & Experiments" section
    lines = content.split('\n')
    new_content = []
    inserted = False

    for line in lines:
        new_content.append(line)
        if line.startswith("## Change History & Experiments") and not inserted:
            new_content.append(enhanced_section)
            inserted = True

    # If we couldn't find the right place, append at the end
    if not inserted:
        new_content.append(enhanced_section)

    # Write the updated content back to the cheat sheet
    with open(cheat_sheet_path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(new_content))

    print(f"Added enhanced predictive bug analysis to {cheat_sheet_path}")
    return True


def generate_prompt(file_path: str, issues: List[Dict]) -> str:
    """
    Generate a multi-persona tree-of-thought prompt for external AI analysis
    """
    with open(file_path, 'r', encoding='utf-8') as f:
        code = f.read()

    # Get the filename without path for context
    filename = os.path.basename(file_path)

    prompt = f"""----------------------------------------------------------------------
# MULTI-PERSONA TREE-OF-THOUGHT ANALYSIS REQUEST
----------------------------------------------------------------------

## FILE UNDER ANALYSIS
FILENAME: {filename}
FULL PATH: {file_path}

----------------------------------------------------------------------
## CODE CONTENT
----------------------------------------------------------------------
```python
{code}
```

----------------------------------------------------------------------
## PREVIOUS ANALYSIS RESULTS
----------------------------------------------------------------------
The following issues were identified by our automated analyzer:
"""

    if issues:
        for i, issue in enumerate(issues, 1):
            prompt += f"{i}. Line {issue['line']}: {issue['type']} - {issue['description']}\n"
            if 'confidence' in issue:
                prompt += f"   Confidence: {issue['confidence']}\n"
            if 'suggestion' in issue:
                prompt += f"   Suggested Fix: {issue['suggestion']}\n"
            prompt += "\n"
    else:
        prompt += "No issues were detected by the automated analyzer.\n\n"

    prompt += """
## Multi-Persona Analysis Framework
Please analyze this code from four distinct perspectives simultaneously:

### SecurityPersona Perspective:
- Focus on security vulnerabilities (injection, resource leaks, credential exposure, unsafe eval/exec, etc.)
- Consider attack vectors and potential exploits
- Rate severity as Critical/High/Medium/Low

### PerformancePersona Perspective:
- Identify performance bottlenecks, inefficiencies, algorithmic issues
- Look for resource mismanagement, memory issues, computational complexity
- Rate severity as High/Medium/Low

### StylePersona Perspective:
- Examine code quality, maintainability, readability
- Identify anti-patterns, style violations, maintainability issues
- Rate severity as High/Medium/Low

### TestPersona Perspective:
- Consider testability, edge cases, error handling
- Identify potential failure points, insufficient validation
- Rate severity as High/Medium/Low

## Tree-of-Thought Process Required
For each significant issue identified, trace through your reasoning:

1. **Initial Observation**: What is the surface-level observation?
2. **Context Analysis**: What is the surrounding context that affects this issue?
3. **Impact Assessment**: What are the potential consequences of this issue?
4. **Confidence Rating**: How confident are you in this assessment (High/Medium/Low)?
5. **Recommendation**: What specific fix would you suggest?

## Requested Output Format
For each issue found, provide:

- **Line Number**: Where the issue occurs
- **Issue Type**: Security/Performance/Style/Testability
- **Severity**: Critical/High/Medium/Low
- **Personas Agreed**: Which personas identified this issue
- **Description**: Detailed explanation with context
- **Suggested Fix**: Specific code modification or approach
- **Confidence Level**: High/Medium/Low with reasoning

## Cross-Reference Request
Please also indicate which of the issues already detected by our analyzer are confirmed as genuine issues, and mention any new issues that our analyzer may have missed.

Please provide a comprehensive analysis following this multi-persona, tree-of-thought approach.
"""

    return prompt


def analyze_file_and_generate_prompt(file_path: str) -> str:
    """
    Analyze a file with our analyzer and generate a multi-persona prompt for external AI
    """
    # First, run our analyzer to get baseline issues
    from enhanced_predictive_bug_analyzer import analyze_file_with_enhanced_analyzer
    issues = analyze_file_with_enhanced_analyzer(file_path)

    # Generate the multi-persona prompt
    prompt = generate_prompt(file_path, issues)

    return prompt


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage:")
        print("  Add analysis to cheat sheet: python comprehensive_predictive_bug_analyzer.py <cheat_sheet_path> <source_file_path>")
        print("  Generate MP prompt: python comprehensive_predictive_bug_analyzer.py p <source_file_path>")
        print("")
        print("Examples:")
        print("  python comprehensive_predictive_bug_analyzer.py _pynexus_output/cheat_sheets/test.py.md test.py")
        print("  python comprehensive_predictive_bug_analyzer.py p test.py")
        sys.exit(1)

    command = sys.argv[1]

    if command == "p":
        if len(sys.argv) < 3:
            print("Missing source file path")
            sys.exit(1)

        source_file_path = sys.argv[2]

        try:
            # Generate the multi-persona prompt
            prompt = analyze_file_and_generate_prompt(source_file_path)

            # Output the prompt to stdout
            print(prompt)

            # Optionally, save to a file
            output_file = f"{source_file_path}_multipersona_prompt.txt"
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(prompt)
            print(f"\nMulti-persona prompt also saved to: {output_file}")
        except Exception as e:
            print(f"Error generating prompt: {e}")
            sys.exit(1)
    else:
        # Original functionality
        if len(sys.argv) < 3:
            print("Usage: python comprehensive_predictive_bug_analyzer.py <cheat_sheet_path> <source_file_path>")
            print("Example: python comprehensive_predictive_bug_analyzer.py _pynexus_output/cheat_sheets/test.py.md test.py")
            sys.exit(1)

        cheat_sheet_path = sys.argv[1]
        source_file_path = sys.argv[2]

        if add_enhanced_analysis_to_cheat_sheet(cheat_sheet_path, source_file_path):
            print("Enhanced predictive bug analysis added successfully")
        else:
            print("Failed to add enhanced predictive bug analysis")