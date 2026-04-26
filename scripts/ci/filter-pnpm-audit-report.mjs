import fs from "node:fs";

const [, , reportPath, thresholdArg = "moderate", prodGraphPath] = process.argv;

if (!reportPath) {
  console.error(
    "Usage: node scripts/ci/filter-pnpm-audit-report.mjs <report.json> [threshold] [prod-graph.json]",
  );
  process.exit(1);
}

const severityOrder = {
  info: 0,
  low: 1,
  moderate: 2,
  high: 3,
  critical: 4,
};

const threshold = severityOrder[thresholdArg] ?? severityOrder.moderate;
const relevantPrefixes = new Set([
  ".",
  "apps/sdk-js",
  "cloudflare-workers",
  "libs/jwt",
  "libs/jwt-react",
]);

const reachableProdModules = new Set();

if (prodGraphPath && fs.existsSync(prodGraphPath)) {
  const graph = JSON.parse(fs.readFileSync(prodGraphPath, "utf8"));
  const visitDependency = (node) => {
    if (!node || typeof node !== "object") return;
    if (typeof node.name === "string" && node.name.length > 0) {
      reachableProdModules.add(node.name);
    }

    const dependencies = node.dependencies;
    if (Array.isArray(dependencies)) {
      for (const dependency of dependencies) visitDependency(dependency);
      return;
    }

    if (dependencies && typeof dependencies === "object") {
      for (const dependency of Object.values(dependencies)) visitDependency(dependency);
    }
  };

  for (const workspace of Array.isArray(graph) ? graph : []) {
    visitDependency(workspace);
  }
}

const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
const advisories = Object.values(report.advisories ?? {});
const findings = [];

for (const advisory of advisories) {
  const severity = severityOrder[advisory.severity] ?? -1;
  if (severity < threshold) continue;

  const matchedPaths = new Set();
  let hasUnscopedFinding = false;

  for (const finding of advisory.findings ?? []) {
    const paths = finding.paths ?? [];
    if (paths.length === 0) {
      hasUnscopedFinding = true;
      continue;
    }

    for (const rawPath of paths) {
      const prefix = rawPath.split(">")[0].trim();
      if (relevantPrefixes.has(prefix)) {
        matchedPaths.add(rawPath.trim());
      }
    }
  }

  if (matchedPaths.size === 0) {
    if (!hasUnscopedFinding) continue;
    if (!reachableProdModules.has(advisory.module_name)) continue;
  }

  findings.push({
    severity: advisory.severity,
    module: advisory.module_name,
    title: advisory.title,
    recommendation: advisory.recommendation,
    paths: [...matchedPaths].slice(0, 8),
    hasUnscopedFinding,
  });
}

if (findings.length === 0) {
  console.log(`No ${thresholdArg}+ production vulnerabilities on shipped npm surfaces.`);
  process.exit(0);
}

console.error(`Found ${findings.length} ${thresholdArg}+ production npm advisories on shipped surfaces:`);
for (const finding of findings) {
  console.error(`- [${finding.severity}] ${finding.module}: ${finding.title}`);
  if (finding.paths.length > 0) {
    for (const path of finding.paths) {
      console.error(`  path: ${path}`);
    }
  }
  if (finding.hasUnscopedFinding) {
    console.error("  path: <unscoped advisory>");
  }
  if (finding.recommendation) {
    console.error(`  fix: ${finding.recommendation}`);
  }
}

process.exit(1);
