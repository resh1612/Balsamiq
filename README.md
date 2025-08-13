# Code Crackers

AI-powered code debugging assistants for Python and Java.

This repository provides two simple, functional console tools that take a code snippet and:
- Identify and categorize issues as syntax, runtime, or logical
- Explain why the issue occurred
- Suggest a fix with either a corrected snippet or step-by-step guidance

Both tools are intentionally lightweight and rule-based ("pseudo-AI") for logical checks.

## Contents
- `debugger.py` — Python CLI for analyzing Python code
- `DebuggerApp.java` — Java console application for analyzing Java code

## Requirements
- Python: Python 3.8+
- Java: JDK 11+ (for syntax diagnostics via `JavaCompiler` API)

## Security Notice
These tools may execute the input code to surface runtime issues. This is not a secure sandbox. Only use with trusted snippets. You can disable Python runtime execution with `--no-run`.

---

## Python Debugging Assistant (CLI)
File: `debugger.py`

Features:
- Syntax analysis using the built-in `ast` module
- Optional runtime execution in a subprocess (with timeout) to capture exceptions
- Rule-based logical checks for common pitfalls (off-by-one errors, mutable default args, improper `None` comparisons, assigning `list.append`, etc.)

### Usage
- Analyze a file:
```bash
python3 debugger.py --file path/to/script.py
```
- Analyze inline code:
```bash
python3 debugger.py --code "for i in range(len(xs)+1): print(xs[i])"
```
- Read from stdin:
```bash
cat script.py | python3 debugger.py
```
- Skip runtime execution:
```bash
python3 debugger.py --file script.py --no-run
```
- Increase runtime timeout (seconds):
```bash
python3 debugger.py --file script.py --timeout 5
```

Exit codes:
- 0: No syntax/runtime errors detected (logical warnings may still be printed)
- 1: Syntax or runtime errors detected

---

## Java Debugging Assistant (Console)
File: `DebuggerApp.java`

Features:
- Syntax diagnostics via the standard `JavaCompiler` API (requires JDK). If unavailable, a helpful notice is shown.
- Rule-based logical checks for common pitfalls:
  - Using `==` for String equality
  - Off-by-one loop bounds with arrays/lists (`<= length/size()`)
  - Potential `NullPointerException` risks (null assignment followed by dereference)

### Compile and Run
- Compile:
```bash
javac DebuggerApp.java
```
- Analyze a file:
```bash
java DebuggerApp --file path/to/Snippet.java
```
- Read from stdin:
```bash
cat Snippet.java | java DebuggerApp
```

Notes:
- If you see "Syntax checks unavailable (JDK required).", install a JDK (e.g., OpenJDK 17+), ensure `javac` is on your `PATH`, and rerun.

---

## How Issues Are Reported
Each tool prints a numbered list with:
- Category: Syntax, Runtime, or Logical
- Kind: Specific detector/exception type
- Message: Concise description
- Why: Human-readable cause
- Fix: Suggested remediation
- Line: Where available, the line number in your snippet

---

## License
MIT