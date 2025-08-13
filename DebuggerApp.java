import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;

/**
 * Code Crackers - Java Debugging Assistant (Console)
 *
 * This application accepts a Java code snippet (via --file or stdin) and:
 *  1) Identifies and categorizes issues as syntax or logical (and potential runtime risks).
 *  2) Explains why the issue likely occurs in human-readable terms.
 *  3) Suggests a fix with examples or step-by-step guidance.
 *
 * Syntax checking uses the standard JavaCompiler API when available (requires a JDK).
 * Logical analysis is a rule-based "pseudo-AI" scanning for patterns such as string
 * comparisons with '==', potential NullPointerException risks, and off-by-one loop conditions.
 */
public class DebuggerApp {

    /** Category for reported issues. */
    enum Category { Syntax, Logical, Runtime }

    /** Simple issue record. */
    static class Issue {
        final Category category;
        final String kind;
        final String message;
        final String explanation;
        final String suggestion;
        final Integer line;

        Issue(Category category, String kind, String message, String explanation, String suggestion, Integer line) {
            this.category = category;
            this.kind = kind;
            this.message = message;
            this.explanation = explanation;
            this.suggestion = suggestion;
            this.line = line;
        }
    }

    /**
     * Entry point.
     * Usage:
     *   java DebuggerApp --file path/to/Snippet.java
     *   cat Snippet.java | java DebuggerApp
     */
    public static void main(String[] args) {
        System.out.println("Code Crackers - Java Debugging Assistant");
        System.out.println("============================================================");

        try {
            Optional<Path> fileArg = parseFileArg(args);
            String code = fileArg.isPresent() ? Files.readString(fileArg.get(), StandardCharsets.UTF_8) : readStdin();

            List<Issue> issues = new ArrayList<>();

            // 1) Syntax (if JavaCompiler available)
            issues.addAll(checkSyntax(code));

            // 2) Logical heuristics
            issues.addAll(analyzeLogicalIssues(code));

            if (issues.isEmpty()) {
                System.out.println("No obvious issues detected.");
                return;
            }

            int idx = 1;
            for (Issue issue : issues) {
                System.out.printf("%d. [%s] %s: %s%n", idx++, issue.category, issue.kind, issue.message);
                if (issue.line != null) {
                    System.out.printf("   - Line: %d%n", issue.line);
                }
                System.out.printf("   - Why: %s%n", issue.explanation);
                System.out.printf("   - Fix: %s%n%n", issue.suggestion);
            }
        } catch (IOException e) {
            System.err.println("Failed to read input: " + e.getMessage());
            System.exit(2);
        }
    }

    private static Optional<Path> parseFileArg(String[] args) {
        for (int i = 0; i < args.length; i++) {
            if ("--file".equals(args[i]) && i + 1 < args.length) {
                return Optional.of(Paths.get(args[i + 1]));
            }
        }
        return Optional.empty();
    }

    private static String readStdin() throws IOException {
        BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        String line;
        while ((line = br.readLine()) != null) {
            sb.append(line).append('\n');
        }
        return sb.toString();
    }

    /** Attempt to compile the snippet using JavaCompiler, reporting syntax diagnostics. */
    private static List<Issue> checkSyntax(String code) throws IOException {
        List<Issue> issues = new ArrayList<>();

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            // Running on a JRE or without tools.jar; skip syntax compilation checks
            issues.add(new Issue(
                Category.Syntax,
                "JavaCompilerUnavailable",
                "Syntax checks unavailable (JDK required).",
                "Java's compiler tools are not available in this runtime. You may be running with a JRE instead of a JDK.",
                "Install a JDK (e.g., OpenJDK 17+) and run again to enable syntax diagnostics.",
                null
            ));
            return issues;
        }

        // Prepare temp directory and file
        Path tempDir = Files.createTempDirectory("cc_java_debug_");
        String className = detectTopLevelTypeName(code).orElse("TempCodeCrackers");
        boolean snippetHasTopLevelType = detectTopLevelTypeName(code).isPresent();

        Path sourceFile = tempDir.resolve(className + ".java");
        String sourceToCompile = snippetHasTopLevelType ? code : wrapInClass(className, code);
        Files.writeString(sourceFile, sourceToCompile, StandardCharsets.UTF_8);

        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager fileManager = compiler.getStandardFileManager(diagnostics, Locale.getDefault(), StandardCharsets.UTF_8)) {
            Iterable<? extends JavaFileObject> units = fileManager.getJavaFileObjectsFromFiles(List.of(sourceFile.toFile()));
            JavaCompiler.CompilationTask task = compiler.getTask(null, fileManager, diagnostics, null, null, units);
            Boolean ok = task.call();
            if (Boolean.TRUE.equals(ok)) {
                return issues; // no syntax errors
            }
            for (Diagnostic<? extends JavaFileObject> d : diagnostics.getDiagnostics()) {
                if (d.getKind() == Diagnostic.Kind.ERROR) {
                    String msg = d.getMessage(Locale.getDefault());
                    Integer line = d.getLineNumber() == Diagnostic.NOPOS ? null : (int) d.getLineNumber();
                    issues.add(new Issue(
                        Category.Syntax,
                        "CompilationError",
                        sanitizeDiagnostic(msg),
                        "The Java compiler reported a syntax or type error while analyzing the snippet.",
                        "Review the reported line and message. Fix missing semicolons, incorrect braces, mismatched types, or typos.",
                        line
                    ));
                }
            }
        } finally {
            // Best-effort cleanup
            try { Files.deleteIfExists(sourceFile); } catch (Exception ignored) {}
            try { Files.deleteIfExists(tempDir); } catch (Exception ignored) {}
        }

        return issues;
    }

    private static String wrapInClass(String className, String snippet) {
        // If the snippet looks like statements, wrap into a main method for compilation
        return "public class " + className + " {\n" +
               "    public static void main(String[] args) throws Exception {\n" +
               indent(snippet, 8) + "\n" +
               "    }\n" +
               "}\n";
    }

    private static String indent(String text, int spaces) {
        String prefix = " ".repeat(spaces);
        String[] lines = text.split("\r?\n", -1);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.length; i++) {
            sb.append(prefix).append(lines[i]);
            if (i < lines.length - 1) sb.append('\n');
        }
        return sb.toString();
    }

    private static Optional<String> detectTopLevelTypeName(String code) {
        // Very light detection of an existing top-level type to avoid double wrapping
        Pattern p = Pattern.compile("(?m)^\\s*(?:public\\s+)?(class|interface|enum)\\s+([A-Za-z_][A-Za-z0-9_]*)\\b");
        Matcher m = p.matcher(code);
        if (m.find()) {
            return Optional.ofNullable(m.group(2));
        }
        return Optional.empty();
    }

    private static String sanitizeDiagnostic(String msg) {
        // Reduce noisy module paths, keep the gist
        return msg.replace('\n', ' ').replace("\r", " ").trim();
    }

    /** Apply rule-based logical checks. */
    private static List<Issue> analyzeLogicalIssues(String code) {
        List<Issue> issues = new ArrayList<>();

        // 1) String comparison with '==' instead of equals
        Pattern strEq = Pattern.compile("\"[^\\\"]*\"\\s*==\\s*[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*\\s*==\\s*\"[^\\\"]*\"");
        Matcher m1 = strEq.matcher(code);
        if (m1.find()) {
            issues.add(new Issue(
                Category.Logical,
                "StringEquality",
                "Using '==' for String comparison",
                "In Java, '==' compares references for objects like String, not values.",
                "Use str.equals(other) or Objects.equals(str, other) for value comparison.",
                lineFromIndex(code, m1.start())
            ));
        }

        // 2) Off-by-one: for (int i = 0; i <= arr.length - 1) or i <= arr.length
        Pattern offByOne1 = Pattern.compile("for\\s*\\(\\s*int\\s+[A-Za-z_][A-Za-z0-9_]*\\s*=\\s*0\\s*;\\s*[A-Za-z_][A-Za-z0-9_]*\\s*<=\\s*[A-Za-z_][A-Za-z0-9_]*\\.length\\s*(?:-\\s*1)?\\s*;" );
        Matcher m2 = offByOne1.matcher(code);
        if (m2.find()) {
            issues.add(new Issue(
                Category.Logical,
                "OffByOne",
                "Suspicious loop condition with '<=' and length",
                "Using '<=' with array.length or list.size() can lead to out-of-bounds access.",
                "Prefer '<' with length/size (e.g., i < arr.length).",
                lineFromIndex(code, m2.start())
            ));
        }

        // 3) Possible NullPointerException risk: assignment to null and later deref
        Pattern nullAssign = Pattern.compile("([A-Za-z_][A-Za-z0-9_]*)\\s*=\\s*null\\s*;\\s*");
        Matcher m3 = nullAssign.matcher(code);
        if (m3.find()) {
            String var = m3.group(1);
            Pattern deref = Pattern.compile("(?m)^.*\\b" + Pattern.quote(var) + "\\s*\\.\\s*[A-Za-z_][A-Za-z0-9_]*\\s*\\(.*");
            if (deref.matcher(code).find()) {
                issues.add(new Issue(
                    Category.Runtime,
                    "PotentialNullPointer",
                    "Variable possibly dereferenced after being set to null",
                    "Dereferencing a null reference will throw NullPointerException at runtime.",
                    "Ensure the variable is initialized to a non-null value or add a null check before use.",
                    lineFromIndex(code, m3.start())
                ));
            }
        }

        // 4) String literal compared with equalsIgnoreCase without null guard (light check)
        Pattern equalsCall = Pattern.compile("\"[^\\\"]*\"\\s*\\.\\s*equals(?:IgnoreCase)?\\s*\\(");
        Matcher m4 = equalsCall.matcher(code);
        if (m4.find()) {
            issues.add(new Issue(
                Category.Logical,
                "EqualsOnLiteral",
                "Calling equals on a literal is fine but consider null-safety",
                "Calling x.equals(y) will throw if x is null. If x might be null, use Objects.equals(x, y).",
                "Use java.util.Objects.equals(a, b) to avoid NullPointerException if either side can be null.",
                lineFromIndex(code, m4.start())
            ));
        }

        // 5) List/array indexing might go out of bounds if <= used with size()
        Pattern offByOne2 = Pattern.compile("for\\s*\\(\\s*int\\s+[A-Za-z_][A-Za-z0-9_]*\\s*=\\s*0\\s*;\\s*[A-Za-z_][A-Za-z0-9_]*\\s*<=\\s*[A-Za-z_][A-Za-z0-9_]*\\.size\\(\\)\\s*;" );
        Matcher m5 = offByOne2.matcher(code);
        if (m5.find()) {
            issues.add(new Issue(
                Category.Logical,
                "OffByOne",
                "Suspicious loop condition with '<=' and size()",
                "Using '<=' with list.size() often leads to IndexOutOfBoundsException.",
                "Prefer '<' with size() (e.g., i < list.size()).",
                lineFromIndex(code, m5.start())
            ));
        }

        return issues;
    }

    private static Integer lineFromIndex(String text, int index) {
        if (index < 0) return null;
        int line = 1;
        for (int i = 0; i < text.length() && i < index; i++) {
            if (text.charAt(i) == '\n') line++;
        }
        return line;
    }
}