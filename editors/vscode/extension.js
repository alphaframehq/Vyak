"use strict";

const vscode = require("vscode");
const { spawn } = require("child_process");

class VyakStdioLspClient {
  constructor(serverPath, serverArgs, outputChannel) {
    this.serverPath = serverPath;
    this.serverArgs = serverArgs;
    this.outputChannel = outputChannel;
    this.proc = null;
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = Buffer.alloc(0);
    this.diagnostics = vscode.languages.createDiagnosticCollection("vyak");
  }

  start() {
    if (this.proc) {
      return;
    }
    this.proc = spawn(this.serverPath, this.serverArgs, {
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.proc.stdout.on("data", (chunk) => this._onStdout(chunk));
    this.proc.stderr.on("data", (chunk) => {
      this.outputChannel.append(chunk.toString("utf8"));
    });
    this.proc.on("exit", (code) => {
      this.outputChannel.appendLine(`[vyak-lsp] exited with code ${code}`);
      this.proc = null;
      for (const [, reject] of this.pending.values()) {
        reject(new Error("vyak-lsp stopped"));
      }
      this.pending.clear();
    });
    return this.request("initialize", {
      processId: process.pid,
      rootUri:
        vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0]
          ? vscode.workspace.workspaceFolders[0].uri.toString()
          : null,
      capabilities: {
        textDocument: {
          hover: { contentFormat: ["markdown", "plaintext"] },
          codeAction: { codeActionLiteralSupport: { codeActionKind: { valueSet: ["quickfix"] } } },
        },
      },
    }).then(() => this.notify("initialized", {}));
  }

  stop() {
    if (!this.proc) {
      return Promise.resolve();
    }
    const p = this.proc;
    this.proc = null;
    this.notify("exit", null);
    p.kill();
    this.diagnostics.dispose();
    return Promise.resolve();
  }

  notify(method, params) {
    this._send({ jsonrpc: "2.0", method, params });
  }

  request(method, params) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this._send({ jsonrpc: "2.0", id, method, params });
    });
  }

  _send(msg) {
    if (!this.proc || !this.proc.stdin.writable) {
      return;
    }
    const body = Buffer.from(JSON.stringify(msg), "utf8");
    const header = Buffer.from(`Content-Length: ${body.length}\r\n\r\n`, "ascii");
    this.proc.stdin.write(Buffer.concat([header, body]));
  }

  _onStdout(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    for (;;) {
      const headerEnd = this.buffer.indexOf("\r\n\r\n");
      if (headerEnd < 0) {
        return;
      }
      const header = this.buffer.slice(0, headerEnd).toString("ascii");
      const m = /Content-Length:\s*(\d+)/i.exec(header);
      if (!m) {
        this.buffer = this.buffer.slice(headerEnd + 4);
        continue;
      }
      const len = Number(m[1]);
      const frameEnd = headerEnd + 4 + len;
      if (this.buffer.length < frameEnd) {
        return;
      }
      const payload = this.buffer.slice(headerEnd + 4, frameEnd).toString("utf8");
      this.buffer = this.buffer.slice(frameEnd);
      this._dispatch(JSON.parse(payload));
    }
  }

  _dispatch(msg) {
    if (typeof msg.id === "number" && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id);
      this.pending.delete(msg.id);
      if (msg.error) {
        entry.reject(new Error(msg.error.message || "LSP error"));
      } else {
        entry.resolve(msg.result);
      }
      return;
    }
    if (msg.method === "textDocument/publishDiagnostics" && msg.params) {
      const uri = vscode.Uri.parse(msg.params.uri);
      const diags = (msg.params.diagnostics || []).map((d) => {
        const r = new vscode.Range(
          d.range.start.line,
          d.range.start.character,
          d.range.end.line,
          d.range.end.character
        );
        const diag = new vscode.Diagnostic(r, d.message, vscode.DiagnosticSeverity.Error);
        diag.code = d.code;
        diag.source = d.source || "vyak";
        return diag;
      });
      this.diagnostics.set(uri, diags);
    }
  }
}

let activeClient = null;

function toLspPos(pos) {
  return { line: pos.line, character: pos.character };
}

function toVsEdit(wsEdit) {
  const out = new vscode.WorkspaceEdit();
  if (!wsEdit || !wsEdit.changes) {
    return out;
  }
  for (const [rawUri, edits] of Object.entries(wsEdit.changes)) {
    const uri = vscode.Uri.parse(rawUri);
    for (const ed of edits) {
      const range = new vscode.Range(
        ed.range.start.line,
        ed.range.start.character,
        ed.range.end.line,
        ed.range.end.character
      );
      out.replace(uri, range, ed.newText);
    }
  }
  return out;
}

async function activate(context) {
  const cfg = vscode.workspace.getConfiguration("vyak");
  const serverPath = cfg.get("server.path", "vk");
  const serverArgs = cfg.get("server.args", ["lsp"]);
  const outputChannel = vscode.window.createOutputChannel("Vyak LSP");

  activeClient = new VyakStdioLspClient(serverPath, serverArgs, outputChannel);
  await activeClient.start();

  const selector = { language: "vyak", scheme: "file" };

  const syncDoc = (doc) => {
    if (doc.languageId === "vyak" && activeClient) {
      activeClient.notify("textDocument/didOpen", {
        textDocument: {
          uri: doc.uri.toString(),
          languageId: "vyak",
          version: doc.version,
          text: doc.getText(),
        },
      });
    }
  };
  vscode.workspace.textDocuments.forEach(syncDoc);

  context.subscriptions.push(
    outputChannel,
    vscode.workspace.onDidOpenTextDocument(syncDoc),
    vscode.workspace.onDidChangeTextDocument((ev) => {
      if (ev.document.languageId === "vyak" && activeClient) {
        activeClient.notify("textDocument/didChange", {
          textDocument: { uri: ev.document.uri.toString(), version: ev.document.version },
          contentChanges: [{ text: ev.document.getText() }],
        });
      }
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.languageId === "vyak" && activeClient) {
        activeClient.notify("textDocument/didSave", {
          textDocument: { uri: doc.uri.toString() },
        });
      }
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (doc.languageId === "vyak" && activeClient) {
        activeClient.notify("textDocument/didClose", {
          textDocument: { uri: doc.uri.toString() },
        });
      }
    }),
    vscode.languages.registerHoverProvider(selector, {
      async provideHover(doc, position) {
        const res = await activeClient.request("textDocument/hover", {
          textDocument: { uri: doc.uri.toString() },
          position: toLspPos(position),
        });
        if (!res || !res.contents) {
          return null;
        }
        return new vscode.Hover(new vscode.MarkdownString(res.contents.value));
      },
    }),
    vscode.languages.registerDefinitionProvider(selector, {
      async provideDefinition(doc, position) {
        const res = await activeClient.request("textDocument/definition", {
          textDocument: { uri: doc.uri.toString() },
          position: toLspPos(position),
        });
        if (!res || !res.uri) {
          return null;
        }
        return new vscode.Location(
          vscode.Uri.parse(res.uri),
          new vscode.Range(
            res.range.start.line,
            res.range.start.character,
            res.range.end.line,
            res.range.end.character
          )
        );
      },
    }),
    vscode.languages.registerCompletionItemProvider(
      selector,
      {
        async provideCompletionItems(doc, position) {
          const items = await activeClient.request("textDocument/completion", {
            textDocument: { uri: doc.uri.toString() },
            position: toLspPos(position),
          });
          return (items || []).map((it) => {
            const ci = new vscode.CompletionItem(it.label);
            ci.detail = it.detail;
            return ci;
          });
        },
      },
      ":",
      "@",
      "/",
      "."
    ),
    vscode.languages.registerDocumentSymbolProvider(selector, {
      async provideDocumentSymbols(doc) {
        const syms = await activeClient.request("textDocument/documentSymbol", {
          textDocument: { uri: doc.uri.toString() },
        });
        return (syms || []).map((s) => {
          const r = new vscode.Range(
            s.range.start.line,
            s.range.start.character,
            s.range.end.line,
            s.range.end.character
          );
          return new vscode.DocumentSymbol(
            s.name,
            s.detail || "",
            vscode.SymbolKind.Function,
            r,
            r
          );
        });
      },
    }),
    vscode.languages.registerDocumentFormattingEditProvider(selector, {
      async provideDocumentFormattingEdits(doc) {
        const edits = await activeClient.request("textDocument/formatting", {
          textDocument: { uri: doc.uri.toString() },
        });
        return (edits || []).map(
          (ed) =>
            new vscode.TextEdit(
              new vscode.Range(
                ed.range.start.line,
                ed.range.start.character,
                ed.range.end.line,
                ed.range.end.character
              ),
              ed.newText
            )
        );
      },
    }),
    vscode.languages.registerCodeActionsProvider(selector, {
      async provideCodeActions(doc, range) {
        const actions = await activeClient.request("textDocument/codeAction", {
          textDocument: { uri: doc.uri.toString() },
          range: { start: toLspPos(range.start), end: toLspPos(range.end) },
        });
        return (actions || []).map((act) => {
          const ca = new vscode.CodeAction(act.title, vscode.CodeActionKind.QuickFix);
          ca.isPreferred = Boolean(act.isPreferred);
          if (act.edit) {
            ca.edit = toVsEdit(act.edit);
          }
          return ca;
        });
      },
    }),
    vscode.commands.registerCommand("vyak.verifyProject", () => {
      const term = vscode.window.createTerminal("Vyak Verify");
      const backend = vscode.workspace
        .getConfiguration("vyak")
        .get("verify.backend", "all");
      term.show();
      term.sendText(`${serverPath} verify . --locked --backend ${backend}`);
    }),
    vscode.commands.registerCommand("vyak.restartServer", async () => {
      if (activeClient) {
        await activeClient.stop();
        await activeClient.start();
        vscode.window.showInformationMessage("Vyak LSP server restarted.");
      }
    })
  );
}

async function deactivate() {
  if (activeClient) {
    await activeClient.stop();
    activeClient = null;
  }
}

module.exports = { activate, deactivate };
