/*
 * CVSS v4.0 runner.
 * The lookup table and scoring routine are derived from FIRST's reference
 * calculator (BSD-2-Clause). This small CLI keeps the Python API dependency
 * free while using the published MacroVector algorithm verbatim.
 */
const fs = require("fs");
const path = require("path");

for (const name of ["cvss_v4_lookup.js", "cvss_v4_max_composed.js", "cvss_v4_max_severity.js", "cvss_v4_score.js"]) {
  const source = fs.readFileSync(path.join(__dirname, name), "utf8");
  (0, eval)(source);
}

const order = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA", "E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"];
const allowed = {
  AV: "NALP", AC: "LH", AT: "NP", PR: "NLH", UI: "NPA", VC: "HLN", VI: "HLN", VA: "HLN", SC: "HLN", SI: "HLN", SA: "HLN",
  E: "XAPU", CR: "XHML", IR: "XHML", AR: "XHML", MAV: "XNALP", MAC: "XLH", MAT: "XNP", MPR: "XNLH", MUI: "XNPA", MVC: "XHLN", MVI: "XHLN", MVA: "XHLN", MSC: "XHLN", MSI: "XSHLN", MSA: "XSHLN"
};

function parseVector(vector) {
  if (typeof vector !== "string" || !vector.startsWith("CVSS:4.0/")) throw new Error("CVSS v4 vector must start with CVSS:4.0/");
  const selected = {};
  const parts = vector.slice("CVSS:4.0/".length).split("/").filter(Boolean);
  for (const part of parts) {
    const [metric, value] = part.split(":");
    if (!metric || !value || !allowed[metric] || value.length !== 1 || !allowed[metric].includes(value)) throw new Error(`Invalid CVSS v4 metric: ${part}`);
    if (selected[metric]) throw new Error(`Duplicate CVSS v4 metric: ${metric}`);
    selected[metric] = value;
  }
  for (const metric of ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]) if (!selected[metric]) throw new Error(`Missing CVSS v4 base metric: ${metric}`);
  for (const metric of ["E", "CR", "IR", "AR"]) if (!selected[metric]) selected[metric] = "X";
  return selected;
}

function canonical(selected) {
  const base = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"];
  const optional = ["E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA"];
  return "CVSS:4.0/" + base.concat(optional).filter((m) => selected[m] !== undefined && selected[m] !== "X").map((m) => `${m}:${selected[m]}`).join("/");
}

try {
  const input = JSON.parse(fs.readFileSync(0, "utf8"));
  const selected = parseVector(input.vector);
  const macro = macroVector(selected);
  const score = cvss_score(selected, cvssLookup_global, maxSeverity, macro);
  let severity = "None";
  if (score >= 9.0) severity = "Critical";
  else if (score >= 7.0) severity = "High";
  else if (score >= 4.0) severity = "Medium";
  else if (score > 0.0) severity = "Low";
  process.stdout.write(JSON.stringify({ version: "4.0", vector: canonical(selected), score, severity, nomenclature: "CVSS-B", macrovector: macro }));
} catch (error) {
  process.stderr.write(String(error.message || error));
  process.exit(2);
}
