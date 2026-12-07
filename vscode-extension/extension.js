const vscode = require("vscode");
const { execFile } = require("child_process");
const path = require("path");

function mapSeverity(sev) {
  if (sev === "CRITICAL" || sev === "HIGH") return vscode.DiagnosticSeverity.Error;
  if (sev === "MEDIUM") return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function auditDocument(doc, collection) {
  const ext = path.extname(doc.fileName).toLowerCase();
  const base = path.basename(doc.fileName);
  const supported = [".c", ".cc", ".cpp", ".h", ".hpp", ".secpol", ".build", ".cmake", ".mk"];
  if (!supported.includes(ext) && base !== "CMakeLists.txt" && base !== "Makefile") return;

  const cwd = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || path.dirname(doc.fileName);
  execFile("python3", ["-m", "qnxguard", "scan", doc.fileName, "--json"], { cwd }, (err, stdout) => {
    if (!stdout) return;
    try {
      const report = JSON.parse(stdout);
      const diags = (report.findings || []).map((f) => {
        const lineIdx = Math.max(0, (f.line || 1) - 1);
        const range = new vscode.Range(lineIdx, 0, lineIdx, 120);
        const diag = new vscode.Diagnostic(
          range,
          `[${f.rule_id}] ${f.title} — Fix: ${f.remediation}`,
          mapSeverity(f.severity)
        );
        diag.source = "QNXGuard 8.0";
        diag.code = f.rule_id;
        return diag;
      });
      collection.set(doc.uri, diags);
    } catch (_) {
      // Ignore malformed stdout on partial edits
    }
  });
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection("qnxguard-8");
  context.subscriptions.push(collection);

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument((doc) => auditDocument(doc, collection)),
    vscode.commands.registerCommand("qnxguard.scanFile", () => {
      if (vscode.window.activeTextEditor) {
        auditDocument(vscode.window.activeTextEditor.document, collection);
      }
    }),
    vscode.commands.registerCommand("qnxguard.qemuPreflight", () => {
      const cwd = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath || process.cwd();
      const ch = vscode.window.createOutputChannel("QNXGuard 8.0");
      ch.show(true);
      execFile("python3", ["-m", "qnxguard", "qemu-preflight", cwd], { cwd }, (_err, stdout, stderr) => {
        ch.appendLine(stdout || stderr || "QNXGuard preflight complete.");
      });
    })
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
