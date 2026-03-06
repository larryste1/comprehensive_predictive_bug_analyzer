# Comprehensive Predictive Bug Analyzer

A sophisticated static analysis tool that combines pattern matching, data flow analysis, and machine learning techniques to predict and identify potential bugs in Python code before they manifest.

## Features

- **Static Analysis**: AST-based code parsing and pattern detection
- **Data Flow Analysis**: Track variable propagation and identify suspicious patterns
- **ML-Powered Classification**: Feature extraction and similarity matching against known bug patterns
- **Contextual Understanding**: Analyze code context and semantic patterns
- **Warning Management**: SQLite-backed storage with status tracking and deduplication
- **Sensitive Data Protection**: Built-in output sanitization for security

## Installation

```bash
# Clone the repository
git clone git@github-larryste1:larryste1/comprehensive_predictive_bug_analyzer.git
cd comprehensive_predictive_bug_analyzer

# No external dependencies required for basic functionality
# Optional: Install ML dependencies for enhanced analysis
pip install scikit-learn numpy
```

## Usage

### Basic Analysis

```bash
python comprehensive_predictive_bug_analyzer.py analyze /path/to/your/code
```

### Analyze Specific Files

```bash
python comprehensive_predictive_bug_analyzer.py analyze file1.py file2.py
```

### View Warnings

```bash
python comprehensive_predictive_bug_analyzer.py list-warnings
```

### Export Results

```bash
python comprehensive_predictive_bug_analyzer.py export-results results.json
```

## Architecture

### Core Components

1. **WarningRecord**: Structured data class for storing warning metadata
2. **Pattern Detector**: Regex and AST-based pattern matching
3. **Data Flow Analyzer**: Tracks variable propagation through code
4. **Feature Extractor**: Generates ML features from code patterns
5. **Warning Database**: SQLite storage for persistent warning tracking
6. **Output Sanitizer**: Prevents sensitive information exposure

### Warning Categories

- **Bug**: Potential runtime errors and logic flaws
- **Security**: Vulnerabilities and unsafe patterns
- **Performance**: Inefficient code patterns
- **Style**: Code quality and maintainability issues

## Project Structure

```
comprehensive_predictive_bug_analyzer/
├── comprehensive_predictive_bug_analyzer.py  # Main analyzer
├── README.md                                  # This file
├── .gitignore                                 # Git ignore rules
└── requirements.txt                           # Python dependencies (optional)
```

## Requirements

- Python 3.8+
- No external dependencies for core functionality
- Optional: `scikit-learn`, `numpy` for ML features

## License

MIT License - See LICENSE file for details

## Version History

- **1.0** (2026-02-03): Initial release
  - Core static analysis engine
  - Data flow analysis
  - Warning management system
  - Output sanitization

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Run tests
5. Submit a pull request

## Support

For issues and feature requests, please open an issue on GitHub.
