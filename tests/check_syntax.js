// Checks every rule with Microsoft's own KQL parser: grammar, column names and types.
// It does not run the rules. Usage: npm install @kusto/language-service-next && node tests/check_syntax.js
const fs = require("fs"), path = require("path"), vm = require("vm");
const lib = path.dirname(require.resolve("@kusto/language-service-next/package.json"));
for (const f of ["bridge.js", "Kusto.Language.Bridge.js"]) vm.runInThisContext(fs.readFileSync(path.join(lib, f), "utf8"), f);
const K = global.Kusto.Language, S = K.Symbols;

const root = path.join(__dirname, "..");
// Same columns and types as the SecurityEvent page in Microsoft's Azure Monitor table reference.
const schema = fs.readFileSync(path.join(root, "sample-logs", "load-sample-logs.kql"), "utf8").match(/datatable(\(.*\))/)[1];
const table = S.TableSymbol.From(schema).WithName("SecurityEvent");
const db = new S.DatabaseSymbol.$ctor1("lab", [table]);
const globals = K.GlobalState.Default.WithDatabase(db);

function problems(text) {
  const found = K.KustoCode.ParseAndAnalyze(text, globals).GetDiagnostics();
  const out = [];
  for (let i = 0; i < found.Count; i++) out.push(found.getItem(i).Message);
  return out;
}

// First prove the checker can fail: a misspelt column and a misspelt function must be reported.
for (const bad of ["SecurityEvent | where EventIDD == 1", "SecurityEvent | extend x = tolowerr(Computer)"])
  if (!problems(bad).length) { console.log("The checker missed a deliberate mistake: " + bad); process.exit(1); }

let failed = 0;
for (const f of fs.readdirSync(path.join(root, "detections")).sort()) {
  const p = problems(fs.readFileSync(path.join(root, "detections", f), "utf8"));
  console.log((p.length ? "FAIL " : "ok   ") + f + (p.length ? "\n  " + p.join("\n  ") : ""));
  failed += p.length;
}
process.exit(failed ? 1 : 0);
